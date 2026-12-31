//! API-key authentication middleware for operator routes.
//!
//! Mirrors the Scala reference's `ApiDirectives.withAuth`
//! (`scorex/core/api/http/ApiDirectives.scala`):
//!
//! * Header name: `api_key` (lowercase, underscore). Not `X-Api-Key`,
//!   not `Authorization` — the existing operator tooling (curl one-liners,
//!   wallet SDKs, Scala node integration tests) all assume `api_key`.
//! * Hash: Blake2b-256 of the raw header bytes → lowercase Base16 (hex).
//! * Compare: constant-time `subtle::ConstantTimeEq` against the
//!   operator-configured `api_key_hash` (also 64-char lowercase hex).
//! * Rejection: HTTP 403 with JSON body
//!   `{ "error": 403, "reason": "invalid.api-key", "detail": null }`,
//!   matching Scala's `ApiError.ApiKeyNotValid`
//!   (`http/api/ApiError.scala:37`).
//!
//! Mounted by [`crate::server`] around the privileged routes (admin controls,
//! mining and block submission); [`crate::wallet`]'s retired wallet and scan
//! paths run the same check before answering `410 wallet_moved`.
//! Without a configured [`ApiSecurity`], they fail closed. Public reads and
//! transaction submissions do not receive the layer.
//!
//! **Mounting discipline**: always attach this gate with
//! `Router::route_layer`, never `Router::layer`. A plain `layer` also
//! wraps the subtree's implicit fallback, and `Router::merge` propagates
//! that wrapped fallback into the assembled router — every unmatched
//! path node-wide then answers `403 invalid.api-key` instead of `404`,
//! masking "route does not exist" as "you need a key". Whole-prefix
//! gating (Scala's `pathPrefix(...) & withAuth`) is preserved via
//! explicit catch-all routes (`unknown_gated_subpath`) that
//! `route_layer` does cover. Regression pinned by
//! `tests/openapi_native_runtime_mount.rs`.

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use blake2::{digest::consts::U32, Blake2b, Digest};
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

mod credentials;
mod guesses;
mod scopes;
pub use credentials::{
    validate_credentials, CredentialInfo, CredentialScope, ScopedCredentialConfig,
};
pub use scopes::required_scope;

/// HTTP header name carrying the operator's plaintext API key. Matches
/// Scala `ApiRoute.apiKeyHeaderName = "api_key"`.
pub const API_KEY_HEADER: &str = "api_key";

/// Operator guidance shared by the compat and v1 gates when no hash is set.
pub const API_KEY_NOT_CONFIGURED: &str =
    "API key not configured: set [api.security] api_key_hash (see docs/configuration.md)";

/// Operator-side state required by [`require_api_key`]. Built once at
/// server boot from the loaded `[api.security].api_key_hash` config
/// field and handed to the middleware via axum state.
#[derive(Debug, Clone)]
pub struct ApiSecurity {
    /// Lowercase Base16 (hex) of the Blake2b-256 hash of the operator's
    /// secret API key. Always 64 chars. Compared in constant time
    /// against the hex digest of incoming `api_key` header bytes.
    api_key_hash_hex: String,
    allow_unauthenticated_legacy_mining: bool,
    credentials: Option<Arc<credentials::CredentialRegistry>>,
    /// Shared by every gate this configuration is cloned into.
    guesses: Arc<guesses::KeyGuesses>,
}

/// Validation errors for the operator-supplied `api_key_hash`. Surfaced
/// at config load so a malformed hash exits the node with a clear shell
/// message rather than silently disabling auth.
#[derive(Debug, thiserror::Error)]
pub enum ApiSecurityError {
    /// Hash string isn't 64 chars (32 bytes hex).
    #[error("api_key_hash must be 64 lowercase hex chars, got {got}")]
    InvalidLength {
        /// Length of the supplied string in bytes.
        got: usize,
    },
    /// Hash contains chars outside `[0-9a-f]`.
    #[error("api_key_hash must be lowercase hex (0-9, a-f only)")]
    InvalidChars,
}

impl ApiSecurity {
    /// Build an [`ApiSecurity`] from the operator's configured hash.
    /// Returns [`ApiSecurityError`] on length or charset violations so
    /// the node refuses to start rather than running with an unparseable
    /// hash silently treated as "always reject."
    pub fn new(api_key_hash_hex: String) -> Result<Self, ApiSecurityError> {
        if api_key_hash_hex.len() != 64 {
            return Err(ApiSecurityError::InvalidLength {
                got: api_key_hash_hex.len(),
            });
        }
        if !api_key_hash_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ApiSecurityError::InvalidChars);
        }
        Ok(Self {
            api_key_hash_hex,
            allow_unauthenticated_legacy_mining: false,
            credentials: None,
            guesses: Arc::default(),
        })
    }

    /// Explicit Scala mining compatibility. Candidate transaction injection
    /// and the v1 operator API always retain authentication.
    pub fn with_unauthenticated_legacy_mining(mut self, allow: bool) -> Self {
        self.allow_unauthenticated_legacy_mining = allow;
        self
    }

    pub fn allow_unauthenticated_legacy_mining(&self) -> bool {
        self.allow_unauthenticated_legacy_mining
    }

    pub fn with_credentials(
        mut self,
        keys: Vec<ScopedCredentialConfig>,
        ledger: std::path::PathBuf,
    ) -> Result<Self, String> {
        validate_credentials(&keys, Some(&self.api_key_hash_hex))?;
        if keys.is_empty() {
            return Ok(self);
        }
        self.credentials = Some(Arc::new(credentials::CredentialRegistry::load(
            keys, ledger,
        )?));
        Ok(self)
    }

    pub fn authorize(&self, presented_key: &[u8], method: &str, path: &str, admin: bool) -> bool {
        if !admin && scopes::accepts_any_scope(method, path) {
            return self.recognizes(presented_key);
        }
        if self.verify(presented_key) {
            return true;
        }
        let Some(scope) = required_scope(method, path) else {
            return false;
        };
        self.credentials.as_ref().is_some_and(|keys| {
            keys.authorize(
                &Self::hash_key(presented_key),
                if admin { CredentialScope::Admin } else { scope },
            )
        })
    }

    /// Whether `presented_key` is the master key or an active scoped key,
    /// whatever its scopes. Grants nothing by itself.
    pub(crate) fn recognizes(&self, presented_key: &[u8]) -> bool {
        self.verify(presented_key)
            || self
                .credentials
                .as_ref()
                .is_some_and(|keys| keys.recognizes(&Self::hash_key(presented_key)))
    }

    pub fn credentials(&self) -> Vec<CredentialInfo> {
        self.credentials
            .as_ref()
            .map(|keys| keys.list())
            .unwrap_or_default()
    }

    pub fn revoke_credential(
        &self,
        id: &str,
    ) -> Result<(), crate::operator_control::OperatorControlError> {
        self.credentials
            .as_ref()
            .ok_or_else(|| {
                crate::operator_control::OperatorControlError::Unavailable(
                    "scoped credentials are unavailable".into(),
                )
            })?
            .revoke(id)
    }

    /// Lowercase Base16 (hex) of the Blake2b-256 of `raw_key`. Matches
    /// Scala `ScorexEncoder.encode(Blake2b256(key))` at
    /// `ApiDirectives.scala:15`. Exposed for the `blake2b256-cli`-style
    /// operator helper and for test oracle pinning.
    pub fn hash_key(raw_key: &[u8]) -> String {
        let mut h = Blake2b::<U32>::new();
        h.update(raw_key);
        hex::encode(h.finalize())
    }

    /// Constant-time check that `presented_key` (raw `api_key` header bytes)
    /// hashes to the configured `api_key_hash`. This is the ONE verification
    /// primitive; both the compat gate ([`require_api_key`]) and the v1 tier
    /// gate ([`crate::v1::auth`]) call it so there is a single api-key scheme
    /// node-wide. The `Choice` is walked end-to-end before the bool collapse.
    pub fn verify(&self, presented_key: &[u8]) -> bool {
        let mut h = Blake2b256::new();
        h.update(presented_key);
        let computed_hex = hex::encode(h.finalize());
        bool::from(
            computed_hex
                .as_bytes()
                .ct_eq(self.api_key_hash_hex.as_bytes()),
        )
    }
}

type Blake2b256 = Blake2b<U32>;

/// axum middleware that gates a router subtree on the `api_key` header.
///
/// Without a configured verifier, returns a distinct 403 with setup guidance.
/// Returns 403 + the Scala-parity JSON envelope on missing header or
/// hash mismatch. Forwards to the inner handler only when the header's
/// Blake2b-256 hex digest matches the configured hash byte-for-byte
/// (constant time).
pub async fn require_api_key(
    State(sec): State<Option<Arc<ApiSecurity>>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let Some(sec) = sec else {
        return reject_unconfigured();
    };
    match authorize_request(&sec, &req) {
        Ok(()) => next.run(req).await,
        Err(refusal) => *refusal,
    }
}

pub(crate) fn reject_unconfigured() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": 403,
            "reason": "api-key-not-configured",
            "detail": API_KEY_NOT_CONFIGURED,
        })),
    )
        .into_response()
}

/// What became of the `api_key` header of a request.
pub(crate) enum KeyCheck {
    Authorized,
    /// No key, a wrong one, or one without the scope the route needs.
    Refused,
    /// Too many wrong keys from this client: this one was not looked at.
    /// Holds the seconds to wait.
    Throttled(u64),
}

impl ApiSecurity {
    /// Check the key of a request to a gated route, for its method and matched
    /// route. Wrong keys use up the client's tries; see [`guesses`].
    pub(crate) fn check_request(&self, req: &Request<Body>, admin: bool) -> KeyCheck {
        let Some(key) = req.headers().get(API_KEY_HEADER) else {
            return KeyCheck::Refused;
        };
        let now = std::time::Instant::now();
        let place = guesses::Presented::AtGate;
        let client = crate::v1::client_ip(req).and_then(guesses::client_of);
        if let Some(wait) = client.and_then(|ip| self.guesses.wait(ip, place, key.as_bytes(), now))
        {
            return KeyCheck::Throttled(wait);
        }
        let route = req
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .map_or(req.uri().path(), |path| path.as_str());
        let authorized = self.authorize(key.as_bytes(), req.method().as_str(), route, admin);
        if let Some(ip) = client {
            self.note_key(ip, place, key.as_bytes(), now);
        }
        if authorized {
            KeyCheck::Authorized
        } else {
            KeyCheck::Refused
        }
    }

    /// Whether a request to an open route carries a configured key. After too
    /// many wrong ones the key is not looked at and counts as unknown.
    pub(crate) fn request_carries_known_key(&self, req: &Request<Body>) -> bool {
        let Some(key) = req.headers().get(API_KEY_HEADER) else {
            return false;
        };
        let now = std::time::Instant::now();
        let place = guesses::Presented::OnOpenRoute;
        let client = crate::v1::client_ip(req).and_then(guesses::client_of);
        if client.is_some_and(|ip| self.guesses.wait(ip, place, key.as_bytes(), now).is_some()) {
            return false;
        }
        if let Some(ip) = client {
            self.note_key(ip, place, key.as_bytes(), now);
        }
        self.recognizes(key.as_bytes())
    }

    fn note_key(
        &self,
        client: std::net::IpAddr,
        place: guesses::Presented,
        key: &[u8],
        now: std::time::Instant,
    ) {
        if self.verify(key) {
            self.guesses.master(client, now);
        } else if self.recognizes(key) {
            self.guesses.scoped(client, key, now);
        } else {
            self.guesses.wrong(client, place, now);
        }
    }
}

/// `Err` holds the response for a request without a valid key, in the shape of
/// the Scala-compatible routes.
pub(crate) fn authorize_request(
    sec: &ApiSecurity,
    req: &Request<Body>,
) -> Result<(), Box<Response>> {
    match sec.check_request(req, false) {
        KeyCheck::Authorized => Ok(()),
        KeyCheck::Refused => Err(Box::new(reject_invalid())),
        KeyCheck::Throttled(wait) => Err(Box::new(reject_throttled(wait))),
    }
}

/// Post-auth catch-all for unknown subpaths under a gated prefix
/// (`/wallet/*`, `/node/*`). Scala gates the whole `pathPrefix` before
/// inner route matching (`(pathPrefix("wallet") & withAuth)`,
/// `WalletApiRoute.scala`), so an unknown gated subpath rejects on the
/// key first; once the key passes we return the house plain `404`
/// (Scala renders its global `handleNotFound` 400 `bad.request`
/// envelope here — `ApiRejectionHandler.scala:35` — the 404 is the same
/// deliberate divergence as the unmounted-surface rule).
///
/// Registered as real routes (`/wallet`, `/wallet/*rest`, …) rather
/// than a subtree fallback so the `route_layer`-mounted gate covers
/// them — see the mounting-discipline note in the module docs.
pub(crate) async fn unknown_gated_subpath() -> StatusCode {
    StatusCode::NOT_FOUND
}

pub(crate) const TOO_MANY_WRONG_KEYS: &str =
    "too many wrong api keys from this address; the next one is checked after the wait";

/// `Retry-After` on the answer to a client that has to wait.
pub(crate) fn with_retry_after(mut response: Response, seconds: u64) -> Response {
    response
        .headers_mut()
        .insert(axum::http::header::RETRY_AFTER, seconds.into());
    response
}

fn reject_throttled(wait: u64) -> Response {
    let body = Json(json!({
        "error": 429,
        "reason": "too-many-wrong-keys",
        "detail": TOO_MANY_WRONG_KEYS,
    }));
    with_retry_after((StatusCode::TOO_MANY_REQUESTS, body).into_response(), wait)
}

pub(crate) fn reject_invalid() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": 403,
            "reason": "invalid.api-key",
            "detail": null,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- helpers -----

    /// External oracle: `Blake2b256("hello") -> "324dcf...72cf"` is
    /// the exact `(secret, hash)` pair pinned in every Scala config
    /// template (`reference/ergo/src/main/resources/{application,
    /// mainnet,testnet,devnet}.conf::apiKeyHash`) AND sent by the
    /// Scala integration test client at
    /// `reference/ergo/src/it/scala/.../api/NodeApi.scala:52`
    /// (`setHeader("api_key", "hello")`). If our implementation
    /// matches this hash, our Blake2b-256 + Base16 lowercase digest
    /// is byte-for-byte parity with the Scala node — any drift would
    /// break operator tools that ship that exact hash.
    ///
    /// The literal is duplicated in three other test fixtures
    /// (`ergo-api/tests/auth.rs`, `ergo-node/src/config.rs::tests`,
    /// `ergo-node/tests/common/mod.rs`). All four MUST stay in sync
    /// with the Scala reference if it ever changes — there is no
    /// shared fixture crate today.
    const HELLO: &[u8] = b"hello";
    const HELLO_BLAKE2B256_HEX: &str =
        "324dcf027dd4a30a932c441f365a25e86b173defa4b8e58948253471b81b72cf";

    // ----- happy path -----

    #[test]
    fn hash_key_matches_scala_oracle_for_hello() {
        assert_eq!(ApiSecurity::hash_key(HELLO), HELLO_BLAKE2B256_HEX);
    }

    #[test]
    fn api_security_new_accepts_valid_lowercase_hex() {
        let sec = ApiSecurity::new(HELLO_BLAKE2B256_HEX.to_string()).expect("valid hex");
        assert_eq!(sec.api_key_hash_hex, HELLO_BLAKE2B256_HEX);
    }

    // ----- error paths -----

    #[test]
    fn api_security_new_rejects_wrong_length() {
        let err = ApiSecurity::new("deadbeef".to_string()).expect_err("too short");
        assert!(matches!(err, ApiSecurityError::InvalidLength { got: 8 }));
    }

    #[test]
    fn api_security_new_rejects_uppercase_hex() {
        // Scala parity (`ScorexEncoder.encode` is lowercase Base16) +
        // operator-facing simplicity (one canonical form, no normalize).
        let upper = HELLO_BLAKE2B256_HEX.to_uppercase();
        let err = ApiSecurity::new(upper).expect_err("uppercase rejected");
        assert!(matches!(err, ApiSecurityError::InvalidChars));
    }

    #[test]
    fn api_security_new_rejects_non_hex_chars() {
        let mut bad = HELLO_BLAKE2B256_HEX.to_string();
        bad.pop();
        bad.push('z');
        let err = ApiSecurity::new(bad).expect_err("non-hex char rejected");
        assert!(matches!(err, ApiSecurityError::InvalidChars));
    }
}
