//! The T0/T1/T2 exposure-tier gate + the startup insecure-posture boot-warn.
//!
//! Three tiers, one api-key scheme:
//! * **[`Tier::Public`]** (T0) — no gate. Bounded by the [`super::governor`],
//!   not by auth.
//! * **[`Tier::Operator`]** (T1) — requires a valid `api_key`. Reuses the
//!   EXISTING [`crate::auth::ApiSecurity::verify`] (Blake2b-256 + constant-time
//!   compare) — there is no second credential scheme.
//! * **[`Tier::Admin`]** (T2) — `api_key` AND loopback-preferred. Off-loopback
//!   the default is **warn-and-allow** (logged loudly); an operator can flip
//!   [`V1AuthConfig::admin_hard_deny_nonloopback`] to hard-deny remote admin
//!   ops with `sensitive_op_disabled`.
//!
//! The compat gate [`crate::auth::require_api_key`] answers the legacy
//! `403 {reason:"invalid.api-key"}` shape and is frozen. This v1 gate answers
//! the standard error envelope with `unauthorized` (401), so v1 clients get
//! uniform errors. Both call the same `verify`.
//!
//! **Boot-warn.** [`warn_startup_posture`] logs a loud warning once at
//! startup when `api_key_hash` matches a known weak/default secret
//! (regardless of bind address — a loopback bind is still reachable by
//! anything with local shell access, and it's exactly what the shipped
//! config template ships with), or when T1/T2 routes are network-reachable
//! with no key configured at all. The server calls it once at startup — see
//! the call-site note on that function. The underlying decision is the
//! pure, testable [`assess_posture`].
//!
//! Each v1 route group mounts [`require_tier`] at the tier its endpoints
//! need; a T2 endpoint additionally relies on an operator-side reverse-proxy
//! loopback rule when the node sits behind one.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{body::Body, extract::State, middleware::Next, response::Response};
use tracing::warn;

use super::error::{v1_error, Reason};
use super::is_trusted_loopback;
use crate::auth::{ApiSecurity, KeyCheck};

/// Exposure tier of a route. Pinned per route/subtree
/// at mount time via [`V1AuthConfig::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// T0 — open, no auth gate (still governor-bounded).
    Public,
    /// T1 — operator; requires a valid `api_key`.
    Operator,
    /// T2 — admin; `api_key` + loopback-preferred.
    Admin,
}

/// Plaintext keys treated as weak/default for the boot-warn. `"hello"` is the
/// value shipped in every Scala config template's `apiKeyHash`
/// (`crate::auth` docs) — the single most likely un-rotated default.
const KNOWN_WEAK_KEYS: &[&[u8]] = &[
    b"hello",
    b"",
    b"changeme",
    b"test",
    b"password",
    b"1234",
    b"admin",
];

/// Operator auth configuration for the v1 tier gate.
#[derive(Clone)]
pub struct V1AuthConfig {
    /// The configured api-key verifier, or `None` when the node runs with no
    /// key. With `None`, T1/T2 routes FAIL CLOSED (`unauthorized`) — the
    /// operator/admin surfaces (shutdown, secret export) must never be open.
    /// The boot-warn makes the misconfiguration loud; this gate makes it safe.
    pub security: Option<Arc<ApiSecurity>>,
    /// When `true`, [`Tier::Admin`] routes hard-deny any non-loopback caller
    /// (even with a valid key) with `sensitive_op_disabled`. Default `false`
    /// = warn-and-allow.
    pub admin_hard_deny_nonloopback: bool,
    /// When `true`, a reverse proxy terminates in front of the v1 API on
    /// loopback, so a loopback peer socket is the PROXY, not a real local
    /// client — the Admin loopback-preferred check must not trust it. Default
    /// `false` (direct bind). See `super::is_trusted_loopback`.
    pub local_reverse_proxy: bool,
}

impl V1AuthConfig {
    /// Build a config. `admin_hard_deny_nonloopback` defaults to `false`
    /// (warn-and-allow).
    pub fn new(security: Option<Arc<ApiSecurity>>) -> Self {
        Self {
            security,
            admin_hard_deny_nonloopback: false,
            local_reverse_proxy: false,
        }
    }

    /// Opt into hard-denying remote [`Tier::Admin`] callers.
    pub fn with_admin_hard_deny(mut self, hard_deny: bool) -> Self {
        self.admin_hard_deny_nonloopback = hard_deny;
        self
    }

    /// Declare that a reverse proxy terminates in front of the v1 API on
    /// loopback. When set, the Admin loopback-preferred check no longer trusts
    /// a loopback peer socket (it is the proxy), closing a spoofed-loopback
    /// privilege-escalation path. See `super::is_trusted_loopback`.
    pub fn with_local_reverse_proxy(mut self, behind_proxy: bool) -> Self {
        self.local_reverse_proxy = behind_proxy;
        self
    }

    /// Share for use as per-route middleware state.
    pub fn into_shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// Per-route middleware state for `from_fn_with_state`, pinning `tier`.
    pub fn state(self: &Arc<Self>, tier: Tier) -> V1AuthState {
        V1AuthState {
            config: Arc::clone(self),
            tier,
        }
    }
}

/// Per-route auth state: shared [`V1AuthConfig`] + the [`Tier`] of the wrapped
/// subtree. Cheap to clone.
#[derive(Clone)]
pub struct V1AuthState {
    config: Arc<V1AuthConfig>,
    tier: Tier,
}

/// axum middleware enforcing the route's [`Tier`].
///
/// Mount per subtree:
/// ```ignore
/// let auth = V1AuthConfig::new(security).into_shared();
/// operator_routes.route_layer(axum::middleware::from_fn_with_state(
///     auth.state(Tier::Operator), require_tier,
/// ))
/// ```
pub async fn require_tier(
    State(state): State<V1AuthState>,
    req: axum::http::Request<Body>,
    next: Next,
) -> Response {
    match state.tier {
        Tier::Public => next.run(req).await,
        Tier::Operator => match check_key(&state.config, &req, state.tier == Tier::Admin) {
            KeyOutcome::Ok => next.run(req).await,
            KeyOutcome::NoKeyConfigured => no_key_configured(),
            KeyOutcome::Rejected(resp) => resp,
        },
        Tier::Admin => {
            match check_key(&state.config, &req, state.tier == Tier::Admin) {
                KeyOutcome::Rejected(resp) => return resp,
                KeyOutcome::NoKeyConfigured => return no_key_configured(),
                KeyOutcome::Ok => {}
            }
            let is_loopback = is_trusted_loopback(&req, state.config.local_reverse_proxy);
            if !is_loopback {
                if state.config.admin_hard_deny_nonloopback {
                    return v1_error(
                        Reason::SensitiveOpDisabled,
                        "admin operations are restricted to loopback",
                        "run this from the node host, or set admin hard-deny off to allow remote",
                    );
                }
                warn!(
                    target: "ergo_api::v1::auth",
                    "T2 admin route served to a non-loopback caller (warn-and-allow); \
                     restrict to loopback or enable admin_hard_deny_nonloopback"
                );
            }
            next.run(req).await
        }
    }
}

/// Result of the api-key check shared by Operator/Admin.
enum KeyOutcome {
    /// Header present and valid.
    Ok,
    /// No key configured node-wide. Public passes; Operator/Admin FAIL CLOSED
    /// (`no_key_configured`) — sensitive routes are never open. The boot-warn
    /// surfaces the misconfiguration.
    NoKeyConfigured,
    /// Missing or invalid key — the rendered `unauthorized` response.
    Rejected(Response),
}

/// The fail-closed response when the node runs with NO api-key configured but
/// a T1/T2 route is reached. Operator/Admin routes gate sensitive operations
/// (shutdown, secret export), so an unconfigured key must DENY, not pass. The
/// boot-warn ([`warn_startup_posture`]) surfaces the misconfiguration loudly;
/// it is not the gate. Answers the standard `unauthorized` (401) envelope.
fn no_key_configured() -> Response {
    v1_error(
        Reason::Unauthorized,
        crate::auth::API_KEY_NOT_CONFIGURED,
        "Configure [api.security] api_key_hash, then restart (see docs/configuration.md)",
    )
}

fn check_key(config: &V1AuthConfig, req: &axum::http::Request<Body>, admin: bool) -> KeyOutcome {
    let Some(sec) = config.security.as_ref() else {
        return KeyOutcome::NoKeyConfigured;
    };
    match sec.check_request(req, admin) {
        KeyCheck::Authorized => KeyOutcome::Ok,
        KeyCheck::Refused => KeyOutcome::Rejected(v1_error(
            Reason::Unauthorized,
            "missing or invalid api_key",
            "send the operator api_key header",
        )),
        KeyCheck::Throttled(wait) => KeyOutcome::Rejected(crate::auth::with_retry_after(
            v1_error(
                Reason::RateLimited,
                crate::auth::TOO_MANY_WRONG_KEYS,
                format!("retry after {wait}s with the operator api_key"),
            ),
            wait,
        )),
    }
}

/// Why a node's exposure posture is insecure (input to the boot-warn).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsecurePosture {
    /// Network-reachable bind with NO api-key configured — T1/T2 FAIL CLOSED
    /// (`no_key_configured`, unusable) until a key is set; flagged so the
    /// operator learns why those routes reject rather than discovering it live.
    NoKeyNetworkReachable,
    /// The api-key hashes a known weak/default secret — reachable by any
    /// local process regardless of bind, and by the network too if the
    /// bind is not loopback.
    WeakDefaultKey,
}

/// Pure posture check: given the api-key verifier
/// and the API bind address, is the T1/T2 surface dangerously exposed?
///
/// A weak/default key is flagged **regardless of bind address**: the shipped
/// `ergo-node.toml` template binds loopback by default, so gating this check
/// behind "network-reachable" meant the single most common misconfiguration
/// (never rotating the template `api_key_hash`) silently never warned —
/// anything with local shell access (any co-resident process or user) still
/// has the key. A missing key on a loopback bind is not flagged: T1/T2 fail
/// closed either way and only the operator can reach loopback, so there is
/// nothing additional to warn about there.
pub fn assess_posture(security: Option<&ApiSecurity>, bind: SocketAddr) -> Option<InsecurePosture> {
    if let Some(sec) = security {
        if KNOWN_WEAK_KEYS.iter().any(|k| sec.verify(k)) {
            return Some(InsecurePosture::WeakDefaultKey);
        }
    }
    if bind.ip().is_loopback() {
        return None;
    }
    match security {
        None => Some(InsecurePosture::NoKeyNetworkReachable),
        Some(_) => None,
    }
}

/// Boot-warn hook. Logs a loud `WARN` if the v1 T1/T2 surface is
/// configured with a weak/default api-key, or is network-reachable with
/// no key configured at all.
///
/// **Call site:** invoked once at server startup in `crate::server`, right
/// after `ApiSecurity` is built and the bind `SocketAddr` is known, before
/// `serve`, alongside the `info!(addr, "api listening")` line.
pub fn warn_startup_posture(security: Option<&ApiSecurity>, bind: SocketAddr) {
    match assess_posture(security, bind) {
        Some(InsecurePosture::NoKeyNetworkReachable) => warn!(
            target: "ergo_api::v1::auth",
            %bind,
            "the API is network-reachable with NO api_key configured — T1 (operator) \
             and T2 (admin) routes FAIL CLOSED (`no_key_configured`, unusable) until \
             [api.security] api_key_hash is set."
        ),
        Some(InsecurePosture::WeakDefaultKey) => warn!(
            target: "ergo_api::v1::auth",
            %bind,
            "INSECURE: the API is configured with a weak/default api_key (e.g. the \
             legacy \"hello\" template value) — reachable by any local process, \
             and by the network too if the bind is not loopback. Rotate \
             api_key_hash immediately."
        ),
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::API_KEY_HEADER;
    use axum::{routing::get, Router};
    use std::net::{IpAddr, Ipv4Addr};
    use tower::ServiceExt;

    // ----- helpers -----

    fn security_for(raw_key: &[u8]) -> Arc<ApiSecurity> {
        Arc::new(ApiSecurity::new(ApiSecurity::hash_key(raw_key)).expect("valid hash"))
    }

    fn strong_security() -> Arc<ApiSecurity> {
        security_for(b"a-strong-rotated-operator-secret-2026")
    }

    fn app(config: &Arc<V1AuthConfig>, tier: Tier) -> Router {
        Router::new()
            .route("/x", get(|| async { "ok" }))
            .route_layer(axum::middleware::from_fn_with_state(
                config.state(tier),
                require_tier,
            ))
    }

    fn request(key: Option<&str>, peer: Option<IpAddr>) -> axum::http::Request<Body> {
        let mut b = axum::http::Request::builder().uri("/x");
        if let Some(k) = key {
            b = b.header(API_KEY_HEADER, k);
        }
        let mut req = b.body(Body::empty()).unwrap();
        if let Some(ip) = peer {
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(SocketAddr::new(ip, 45000)));
        }
        req
    }

    async fn status(config: &Arc<V1AuthConfig>, tier: Tier, req: axum::http::Request<Body>) -> u16 {
        app(config, tier)
            .oneshot(req)
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    const REMOTE: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // ----- happy path / accept-reject matrix -----

    #[tokio::test]
    async fn public_tier_needs_no_key() {
        let cfg = V1AuthConfig::new(Some(strong_security())).into_shared();
        assert_eq!(
            status(&cfg, Tier::Public, request(None, Some(REMOTE))).await,
            200
        );
    }

    #[tokio::test]
    async fn operator_rejects_missing_key_with_unauthorized_401() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey"))).into_shared();
        let resp = app(&cfg, Tier::Operator)
            .oneshot(request(None, Some(REMOTE)))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["reason"], "unauthorized");
    }

    #[tokio::test]
    async fn operator_rejects_wrong_key() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey"))).into_shared();
        assert_eq!(
            status(&cfg, Tier::Operator, request(Some("wrong"), Some(REMOTE))).await,
            401
        );
    }

    #[tokio::test]
    async fn operator_accepts_valid_key() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey"))).into_shared();
        assert_eq!(
            status(
                &cfg,
                Tier::Operator,
                request(Some("secretkey"), Some(REMOTE))
            )
            .await,
            200
        );
    }

    #[tokio::test]
    async fn operator_fails_closed_when_no_key_configured() {
        // No key node-wide ⇒ Operator FAILS CLOSED with `unauthorized` (401):
        // sensitive routes must never be open. Boot-warn is loud, not the gate.
        let cfg = V1AuthConfig::new(None).into_shared();
        let resp = app(&cfg, Tier::Operator)
            .oneshot(request(None, Some(REMOTE)))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["reason"], "unauthorized");
        assert_eq!(v["error"]["message"], crate::auth::API_KEY_NOT_CONFIGURED);
        assert_eq!(
            v["error"]["detail"],
            "Configure [api.security] api_key_hash, then restart (see docs/configuration.md)"
        );
    }

    #[tokio::test]
    async fn admin_fails_closed_when_no_key_configured_even_from_loopback() {
        // No key ⇒ Admin FAILS CLOSED before the loopback check even runs.
        let cfg = V1AuthConfig::new(None).into_shared();
        let resp = app(&cfg, Tier::Admin)
            .oneshot(request(None, Some(LOCAL)))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["reason"], "unauthorized");
        assert_eq!(v["error"]["message"], crate::auth::API_KEY_NOT_CONFIGURED);
        assert_eq!(
            v["error"]["detail"],
            "Configure [api.security] api_key_hash, then restart (see docs/configuration.md)"
        );
    }

    #[tokio::test]
    async fn admin_behind_declared_proxy_treats_loopback_as_remote() {
        // local_reverse_proxy=true + hard-deny ⇒ a loopback socket (the proxy)
        // is NOT trusted, so a "loopback" caller is denied like any remote one.
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey")))
            .with_admin_hard_deny(true)
            .with_local_reverse_proxy(true)
            .into_shared();
        let resp = app(&cfg, Tier::Admin)
            .oneshot(request(Some("secretkey"), Some(LOCAL)))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["reason"], "sensitive_op_disabled");
    }

    #[tokio::test]
    async fn admin_declared_proxy_default_policy_allows_valid_key() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey")))
            .with_local_reverse_proxy(true)
            .into_shared();
        assert_eq!(
            status(&cfg, Tier::Admin, request(Some("secretkey"), Some(LOCAL))).await,
            200
        );
    }

    #[tokio::test]
    async fn admin_accepts_valid_key_from_loopback() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey"))).into_shared();
        assert_eq!(
            status(&cfg, Tier::Admin, request(Some("secretkey"), Some(LOCAL))).await,
            200
        );
    }

    #[tokio::test]
    async fn admin_warn_and_allow_remote_by_default() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey"))).into_shared();
        // Valid key, remote peer, default policy ⇒ allowed (with a logged warn).
        assert_eq!(
            status(&cfg, Tier::Admin, request(Some("secretkey"), Some(REMOTE))).await,
            200
        );
    }

    #[tokio::test]
    async fn admin_hard_deny_rejects_remote_even_with_valid_key() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey")))
            .with_admin_hard_deny(true)
            .into_shared();
        let resp = app(&cfg, Tier::Admin)
            .oneshot(request(Some("secretkey"), Some(REMOTE)))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["reason"], "sensitive_op_disabled");
    }

    #[tokio::test]
    async fn admin_hard_deny_still_allows_loopback() {
        let cfg = V1AuthConfig::new(Some(security_for(b"secretkey")))
            .with_admin_hard_deny(true)
            .into_shared();
        assert_eq!(
            status(&cfg, Tier::Admin, request(Some("secretkey"), Some(LOCAL))).await,
            200
        );
    }

    // ----- boot-warn predicate -----

    fn sock(ip: IpAddr) -> SocketAddr {
        SocketAddr::new(ip, 9053)
    }

    #[test]
    fn posture_loopback_bind_with_no_key_is_not_flagged() {
        // No key at all on loopback: T1/T2 fail closed either way, and only
        // the operator can reach loopback — nothing extra to warn about.
        assert_eq!(assess_posture(None, sock(LOCAL)), None);
    }

    #[test]
    fn posture_loopback_bind_with_weak_key_is_flagged() {
        // The shipped ergo-node.toml template binds loopback by default;
        // gating the weak-key warning behind "network-reachable" meant an
        // un-rotated template key never warned. Must fire regardless of bind.
        let weak = security_for(b"hello");
        assert_eq!(
            assess_posture(Some(&weak), sock(LOCAL)),
            Some(InsecurePosture::WeakDefaultKey)
        );
    }

    #[test]
    fn posture_no_key_network_reachable_is_flagged() {
        assert_eq!(
            assess_posture(None, sock(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            Some(InsecurePosture::NoKeyNetworkReachable)
        );
    }

    #[test]
    fn posture_weak_default_key_network_reachable_is_flagged() {
        let weak = security_for(b"hello");
        assert_eq!(
            assess_posture(Some(&weak), sock(REMOTE)),
            Some(InsecurePosture::WeakDefaultKey)
        );
    }

    #[test]
    fn posture_strong_key_network_reachable_is_clean() {
        let strong = strong_security();
        assert_eq!(assess_posture(Some(&strong), sock(REMOTE)), None);
    }

    /// Both gates count wrong keys together, per client: after ten, the next
    /// key waits, right or wrong. Other clients, loopback, and a client that
    /// has shown a right key go on.
    #[tokio::test]
    async fn wrong_keys_are_limited_per_client_on_both_gates() {
        let raw = "a-strong-rotated-operator-secret-2026";
        let security = strong_security();
        let config = V1AuthConfig::new(Some(security.clone())).into_shared();
        let native = app(&config, Tier::Operator);
        let compat = Router::new()
            .route("/x", get(|| async { "ok" }))
            .route_layer(axum::middleware::from_fn_with_state(
                Some(security),
                crate::auth::require_api_key,
            ));
        let ip = |last: u8| Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)));
        let send = |router: &Router, key: &str, peer: Option<IpAddr>| {
            router.clone().oneshot(request(Some(key), peer))
        };
        // A client that has shown the key keeps access whatever follows.
        assert_eq!(send(&native, raw, ip(9)).await.unwrap().status(), 200);
        for i in 0..5 {
            for peer in [ip(1), ip(9), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))] {
                let guess = format!("guess-{i}");
                assert_eq!(send(&native, &guess, peer).await.unwrap().status(), 401);
                assert_eq!(send(&compat, &guess, peer).await.unwrap().status(), 403);
            }
        }
        for key in [raw, "guess"] {
            for router in [&native, &compat] {
                let refused = send(router, key, ip(1)).await.unwrap();
                assert_eq!(refused.status(), 429);
                assert!(refused
                    .headers()
                    .contains_key(axum::http::header::RETRY_AFTER));
            }
        }
        for peer in [ip(2), ip(9), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))] {
            assert_eq!(send(&native, raw, peer).await.unwrap().status(), 200);
            assert_eq!(send(&compat, raw, peer).await.unwrap().status(), 200);
        }
        // Without a key there is nothing to try.
        let without = native.clone().oneshot(request(None, ip(1))).await.unwrap();
        assert_eq!(without.status(), 401);
    }
}
