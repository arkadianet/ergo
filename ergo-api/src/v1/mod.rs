//! `/api/v1/*` product-API shared primitives.
//!
//! Four pieces of infrastructure every v1 endpoint depends on, built ONCE
//! here:
//!
//! * [`crate::v1::error`] — the nested error envelope `{error:{reason,message,detail}}`
//!   and the canonical [`crate::v1::error::Reason`] enum with its status mapping.
//! * [`crate::v1::cursor`] — the one opaque, versioned cursor codec + `page` builder.
//! * [`crate::v1::governor`] — the per-IP token-bucket rate/cost governor with per-route-class
//!   weights, loopback-exempt.
//! * [`crate::v1::auth`] — the T0/T1/T2 tier split reusing the existing [`crate::auth`]
//!   api-key verification, plus the boot-warn posture check.
//!
//! This module is pure infrastructure; every v1 route group ([`crate::v1::routes`],
//! [`crate::v1::operator`], [`crate::v1::script`], [`crate::v1::webhooks`]) consumes it.
//! Re-exports below are the stable surface those groups import.

pub mod auth;
pub mod blocking;
pub mod compute;
pub mod cursor;
pub mod decode;
pub mod error;
pub mod governor;
pub mod mempool_depth;
pub mod openapi;
pub mod operator;
pub mod pricing;
pub mod realtime;
mod results;
pub mod routes;
pub mod script;
pub mod tx_check;
pub mod webhooks;

pub use auth::{
    assess_posture, warn_startup_posture, InsecurePosture, Tier, V1AuthConfig, V1AuthState,
};
pub use blocking::{BlockingReads, BlockingReadsConfig, BlockingReadsConfigError, ReadLane};
pub use compute::ComputePool;
pub use cursor::{
    clamp_limit, decode_cursor, decode_opt_cursor, encode_cursor, CursorError, CursorPayload, Page,
    CURSOR_VERSION, DEFAULT_LIMIT, MAX_LIMIT,
};
pub use decode::{decode_box, entry_by_id, ProtocolEntry, REGISTRY};
pub use error::{v1_error, Reason, V1Error, V1ErrorInner};
pub use governor::{Governor, GovernorConfig, GovernorConfigError, GovernorState, RouteClass};
pub use mempool_depth::{
    sample_into, spawn_depth_sampler, MempoolDepthRing, MempoolDepthSample,
    DEFAULT_SAMPLE_INTERVAL, DEPTH_RING_CAP,
};
pub use operator::{operator_router, OperatorState};
pub use realtime::{spawn_event_bridge, ConnLimiter, RealtimeBus, RealtimeHandle};
#[doc(hidden)]
pub use routes::transactions::submit_reason;
pub use routes::{
    batch_router, v1_router, wallet_chain_router, V1ChainState, V1State, WalletChainState,
};
pub use script::{script_router, OracleVerdict, ScalaOracle, ScriptConfig, ScriptState};
pub use webhooks::{
    spawn_webhook_worker, webhooks_router, ReqwestSink, WebhookEngine, WebhookSink, WebhooksHandle,
    WebhooksState,
};

#[derive(Clone, Copy)]
pub(crate) struct SupplementalRoute {
    pub axum_path: &'static str,
    pub openapi_path: &'static str,
    pub methods: &'static [&'static str],
}

macro_rules! supplemental_route {
    ($name:ident, $axum:literal, $openapi:literal, [$($method:literal),+ $(,)?]) => {
        pub(crate) const $name: SupplementalRoute = SupplementalRoute {
            axum_path: $axum,
            openapi_path: $openapi,
            methods: &[$($method),+],
        };
    };
}

supplemental_route!(
    MEMPOOL_SUBMIT_ALIAS,
    "/api/v1/mempool/submit",
    "/api/v1/mempool/submit",
    ["post"]
);
supplemental_route!(
    MEMPOOL_CHECK_ALIAS,
    "/api/v1/mempool/check",
    "/api/v1/mempool/check",
    ["post"]
);
supplemental_route!(
    ADDRESS_BOXES_ALIAS,
    "/api/v1/addresses/{address}/boxes",
    "/api/v1/addresses/{address}/boxes",
    ["get"]
);
supplemental_route!(
    ADDRESS_UNSPENT_ALIAS,
    "/api/v1/addresses/{address}/unspent",
    "/api/v1/addresses/{address}/unspent",
    ["get"]
);

pub(crate) const SUPPLEMENTAL_ROUTES: &[SupplementalRoute] = &[
    MEMPOOL_SUBMIT_ALIAS,
    MEMPOOL_CHECK_ALIAS,
    ADDRESS_BOXES_ALIAS,
    ADDRESS_UNSPENT_ALIAS,
];

use axum::extract::ConnectInfo;
use axum::http::Request;
use std::net::{IpAddr, SocketAddr};

/// The client IP for rate-bucketing / loopback checks, read from the
/// [`ConnectInfo<SocketAddr>`] extension axum installs when the server is
/// served with `.into_make_service_with_connect_info::<SocketAddr>()`.
///
/// Returns `None` when connect-info is absent (e.g. a test harness, or a
/// server not yet wired for connect-info). Callers decide the fail-safe:
/// [`crate::v1::governor`] applies a shared "unknown" bucket (never a blanket exemption)
/// and [`crate::v1::auth`] treats an unknown IP as non-loopback.
///
/// `X-Forwarded-For` is deliberately NOT trusted here — it is client-spoofable
/// and the loopback exemption is a security boundary. Operators terminating v1
/// behind a reverse proxy configure the proxy to preserve the real peer.
pub(crate) fn client_ip<B>(req: &Request<B>) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
}

/// Whether `req` should be treated as **trusted loopback** for privilege
/// purposes — the [`crate::v1::governor`]'s loopback exemption and the [`crate::v1::auth`] Admin
/// tier's loopback-preferred check.
///
/// Trust is derived ONLY from the real peer socket ([`client_ip`]). When
/// `local_reverse_proxy` is set the operator has declared a reverse proxy on
/// loopback in front of the API: the peer socket is then the PROXY, not a real
/// local client, so its loopback-ness is meaningless and trust is withdrawn
/// (fail closed). `X-Forwarded-For` is deliberately NOT consulted
/// (client-spoofable) — loopback trust must come from a real peer address or
/// explicit operator config, never inferred from a proxy socket.
pub(crate) fn is_trusted_loopback<B>(req: &Request<B>, local_reverse_proxy: bool) -> bool {
    if local_reverse_proxy {
        return false;
    }
    // A `[::]` listener reports a local IPv4 client as `::ffff:127.0.0.1`.
    client_ip(req).is_some_and(|ip| ip.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use std::net::Ipv4Addr;

    // ----- helpers -----

    fn req_with_peer(ip: Option<IpAddr>) -> Request<Body> {
        let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
        if let Some(ip) = ip {
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 40000)));
        }
        req
    }

    // ----- happy path -----

    #[test]
    fn loopback_socket_is_trusted_on_direct_bind() {
        // Default (no proxy declared): a real loopback peer is trusted.
        let req = req_with_peer(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_trusted_loopback(&req, false));
    }

    #[test]
    fn loopback_socket_is_not_trusted_behind_declared_proxy() {
        // The loopback socket is the reverse proxy, not a real local client.
        let req = req_with_peer(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_trusted_loopback(&req, true));
    }

    #[test]
    fn non_loopback_peer_is_never_trusted() {
        let req = req_with_peer(Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        assert!(!is_trusted_loopback(&req, false));
        assert!(!is_trusted_loopback(&req, true));
    }

    #[test]
    fn mapped_ipv4_loopback_is_trusted_like_ipv4() {
        let mapped = |ip: Ipv4Addr| req_with_peer(Some(IpAddr::V6(ip.to_ipv6_mapped())));
        assert!(is_trusted_loopback(&mapped(Ipv4Addr::LOCALHOST), false));
        assert!(!is_trusted_loopback(&mapped(Ipv4Addr::LOCALHOST), true));
        let remote = Ipv4Addr::new(203, 0, 113, 7);
        assert!(!is_trusted_loopback(&mapped(remote), false));
    }

    #[test]
    fn absent_connect_info_is_not_trusted() {
        // No ConnectInfo ⇒ unknown peer ⇒ never loopback-privileged.
        let req = req_with_peer(None);
        assert!(!is_trusted_loopback(&req, false));
        assert!(!is_trusted_loopback(&req, true));
    }

    // ----- error paths -----

    #[test]
    fn loopback_trust_remote_peer_spoofing_forwarded_header_is_untrusted() {
        let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let mut req = req_with_peer(Some(remote));
        req.headers_mut()
            .insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        assert_eq!(client_ip(&req), Some(remote));
        assert!(!is_trusted_loopback(&req, false));
        assert!(!is_trusted_loopback(&req, true));
    }
}
