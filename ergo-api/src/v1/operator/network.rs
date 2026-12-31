//! `network/*` handlers. The peer list is public; `connect`, `disconnect`, bans
//! and the removal of saved peers need the operator key and are acknowledged by
//! the node action loop.

use std::net::SocketAddr;
use utoipa::ToSchema;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{keyed_page, ListQuery, OperatorState};
use crate::types::{ApiPeer, ApiPeerState};
use crate::v1::error::{v1_error, Reason, V1Error};
use crate::v1::routes::dto::CollectionMeta;
use crate::v1::routes::extract::V1Query;

/// Default/hard page size for the peer list (node-bounded, so the default is
/// generous and one page is the common case).
const PEERS_DEFAULT_LIMIT: u32 = 256;
const PEERS_MAX_LIMIT: u32 = 1024;

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeersQuery {
    state: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

/// A row of the peer list.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum NetworkPeer {
    /// A peer this node tracks.
    Tracked(Box<ApiPeer>),
    /// A banned address; `state` is `blacklisted`.
    Blacklisted { addr: String, state: &'static str },
}

impl NetworkPeer {
    fn addr(&self) -> &str {
        match self {
            Self::Tracked(peer) => &peer.addr,
            Self::Blacklisted { addr, .. } => addr,
        }
    }
}

/// Counters over all peers.
#[derive(Serialize, ToSchema)]
pub(crate) struct PeersMeta {
    /// `null` when this node has no chain reader.
    modifiers: Option<ModifierCounts>,
}

/// Blocks, headers and transactions asked of peers.
#[derive(Serialize, ToSchema)]
pub(crate) struct ModifierCounts {
    requested: u32,
    received: u32,
    failed: u32,
}

/// Strip the Java `InetAddress.toString()` decoration (`hostname/1.2.3.4:9030`
/// or `/1.2.3.4:9030`) down to the bare `ip[:port]` after the last `/`.
fn clean_blacklist_addr(raw: &str) -> String {
    match raw.rsplit_once('/') {
        Some((_, tail)) => tail.to_string(),
        None => raw.to_string(),
    }
}

/// `GET /api/v1/network/peers` — public.
#[utoipa::path(
    get, path = "/api/v1/network/peers", tag = "network",
    params(
        ("state" = Option<String>, Query, description = "Only peers in this state: `active` (handshake complete), `connecting`, `handshaking`, `degraded` or `disconnected`; or `blacklisted` for the banned addresses. Default: every tracked peer"),
        ("limit" = Option<u32>, Query, description = "Page size (default 256, cap 1024)"),
        ("cursor" = Option<String>, Query, description = "Opaque page cursor from a prior response of the same `state`"),
    ),
    responses(
        (status = 200, description = "Peers by address, each with its height and, in `details`, its chain status; `meta` counts what was asked of all peers", body = CollectionMeta<NetworkPeer, PeersMeta>),
        (status = 400, description = "Invalid state or cursor", body = V1Error),
        (status = 503, description = "Chain reader unavailable (only for `state=blacklisted`)", body = V1Error),
    ),
)]
pub(crate) async fn peers(
    State(s): State<OperatorState>,
    V1Query(q): V1Query<PeersQuery>,
) -> Response {
    let tracked = |keep: Option<ApiPeerState>| -> Vec<NetworkPeer> {
        s.read
            .peers()
            .into_iter()
            .filter(|peer| keep.is_none_or(|state| peer.state == state))
            .map(|peer| NetworkPeer::Tracked(Box::new(peer)))
            .collect()
    };
    let (scope, rows) = match q.state.as_deref() {
        None => ("tracked", tracked(None)),
        Some("connecting") => ("connecting", tracked(Some(ApiPeerState::Connecting))),
        Some("handshaking") => ("handshaking", tracked(Some(ApiPeerState::Handshaking))),
        Some("active") => ("active", tracked(Some(ApiPeerState::Active))),
        Some("degraded") => ("degraded", tracked(Some(ApiPeerState::Degraded))),
        Some("disconnected") => ("disconnected", tracked(Some(ApiPeerState::Disconnected))),
        Some("blacklisted") => {
            let chain = match s.chain() {
                Ok(c) => c,
                Err(e) => return *e,
            };
            let banned = chain.peers_blacklisted().addresses;
            let rows = banned.iter().map(|addr| NetworkPeer::Blacklisted {
                addr: clean_blacklist_addr(addr),
                state: "blacklisted",
            });
            ("blacklisted", rows.collect())
        }
        Some(_) => {
            return v1_error(
                Reason::InvalidParams,
                "unknown peer state",
                "use active, connecting, handshaking, degraded, disconnected or blacklisted",
            )
        }
    };
    let modifiers = s.chain.as_ref().map(|chain| {
        let counts = chain.peers_track_info();
        ModifierCounts {
            requested: counts.num_requested,
            received: counts.num_received,
            failed: counts.num_failed,
        }
    });
    let page = ListQuery {
        limit: q.limit,
        cursor: q.cursor,
    };
    match keyed_page(
        rows,
        scope,
        NetworkPeer::addr,
        &page,
        PEERS_DEFAULT_LIMIT,
        PEERS_MAX_LIMIT,
    ) {
        Ok((items, page)) => Json(CollectionMeta {
            items,
            page,
            meta: PeersMeta { modifiers },
        })
        .into_response(),
        Err(error) => *error,
    }
}

/// `POST /api/v1/network/connect` — T1. Body: JSON string `"host:port"`. Reuses
/// [`NodeAdmin::connect_to_peer`](crate::traits::NodeAdmin) (fire-and-forget
/// dial). `200 "OK"` on accepted; `400 invalid_address` on unparseable input.
/// Preserves the saner-than-Scala divergences (IPv6 accepted, unresolvable host
/// → 400 not 500, out-of-range port → 400). `503 route_unavailable` with no
/// admin bridge.
#[utoipa::path(
    post, path = "/api/v1/network/connect", tag = "network",
    request_body(content = String, description = "JSON string \"host:port\" to dial"),
    responses(
        (status = 200, description = "Dial accepted (fire-and-forget) — literal \"OK\"", body = String),
        (status = 400, description = "Malformed body, or host:port did not parse/resolve", body = V1Error),
        (status = 503, description = "Admin control bridge not wired on this node", body = V1Error),
    ),
    security(("ApiKeyAuth" = [])),
)]
pub(crate) async fn connect(State(s): State<OperatorState>, body: axum::body::Bytes) -> Response {
    let admin = match s.admin() {
        Ok(a) => a,
        Err(e) => return *e,
    };
    let addr_str = match serde_json::from_slice::<String>(&body) {
        Ok(s) => s,
        Err(_) => {
            return v1_error(
                Reason::BadRequest,
                "request body must be a json string \"host:port\"",
                "send a JSON string, e.g. \"1.2.3.4:9030\"",
            )
        }
    };
    // Fast path: literal ip:port. Fallback: async DNS for hostnames.
    let addr = match addr_str.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => match tokio::net::lookup_host(addr_str.as_str()).await {
            Ok(mut iter) => match iter.next() {
                Some(a) => a,
                None => {
                    return v1_error(
                        Reason::InvalidAddress,
                        "address resolved to nothing",
                        "supply a reachable host:port",
                    )
                }
            },
            Err(_) => {
                return v1_error(
                    Reason::InvalidAddress,
                    "not a valid host:port",
                    "supply an ip:port or a resolvable host:port",
                )
            }
        },
    };
    admin.connect_to_peer(addr);
    (StatusCode::OK, Json(json!("OK"))).into_response()
}

#[derive(Debug, serde::Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BanRequest {
    addr: String,
    #[serde(default = "default_ban_duration")]
    duration_secs: u64,
}

fn default_ban_duration() -> u64 {
    1800
}

fn parse_ip(raw: &str) -> Option<std::net::IpAddr> {
    raw.parse()
        .ok()
        .or_else(|| raw.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
}

#[utoipa::path(post, path = "/api/v1/network/blacklist", tag = "network",
    request_body = BanRequest,
    responses((status = 204, description = "IP-wide timed ban persisted and sessions disconnected"),
        (status = 400, description = "Invalid address or duration", body = V1Error),
        (status = 503, description = "Persistence or runtime unavailable", body = V1Error)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn blacklist_add(
    State(s): State<OperatorState>,
    body: axum::body::Bytes,
) -> Response {
    let request: BanRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            return v1_error(Reason::BadRequest, "invalid ban request", error.to_string())
        }
    };
    let Some(ip) = parse_ip(&request.addr) else {
        return v1_error(
            Reason::InvalidAddress,
            "ban address must be an IP or socket address",
            "hostnames are not accepted for IP-wide bans",
        );
    };
    if !(1..=31_536_000).contains(&request.duration_secs) {
        return v1_error(
            Reason::OutOfRange,
            "invalid ban duration",
            "duration_secs must be between 1 and 31536000",
        );
    }
    control(
        s,
        crate::operator_control::PeerControl::Ban {
            ip,
            duration_secs: request.duration_secs,
        },
    )
    .await
}

#[utoipa::path(delete, path = "/api/v1/network/blacklist/{addr}", tag = "network",
    params(("addr" = String, Path, description = "IP or socket address to unban, including IPv6")),
    responses((status = 204, description = "Unban persisted"),
        (status = 400, description = "Invalid address", body = V1Error)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn blacklist_remove(
    State(s): State<OperatorState>,
    Path(addr): Path<String>,
) -> Response {
    let Some(ip) = parse_ip(&addr) else {
        return v1_error(
            Reason::InvalidAddress,
            "unban address must be an IP or socket address",
            "supply the canonical IP shown in blacklisted peers",
        );
    };
    control(s, crate::operator_control::PeerControl::Unban { ip }).await
}

#[utoipa::path(post, path = "/api/v1/network/disconnect", tag = "network",
    request_body = String,
    responses((status = 200, description = "Reports whether a session was closed; future dialing remains enabled", body = crate::operator_control::PeerControlResult)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn disconnect(
    State(s): State<OperatorState>,
    body: axum::body::Bytes,
) -> Response {
    let addr = match serde_json::from_slice::<String>(&body)
        .ok()
        .and_then(|raw| raw.parse().ok())
    {
        Some(addr) => addr,
        None => {
            return v1_error(
                Reason::InvalidAddress,
                "body must be a JSON socket-address string",
                "send the exact ip:port from the peer list",
            )
        }
    };
    control(s, crate::operator_control::PeerControl::Disconnect { addr }).await
}

#[utoipa::path(delete, path = "/api/v1/network/peers/{addr}", tag = "network",
    params(("addr" = String, Path, description = "Socket address to remove from saved peers")),
    responses((status = 200, description = "Saved dial metadata removed; reports whether a session was closed", body = crate::operator_control::PeerControlResult)),
    security(("ApiKeyAuth" = [])))]
pub(crate) async fn remove(State(s): State<OperatorState>, Path(addr): Path<String>) -> Response {
    let addr = match addr.parse() {
        Ok(addr) => addr,
        Err(_) => {
            return v1_error(
                Reason::InvalidAddress,
                "peer address must be ip:port",
                "configured seeds may reappear after restart; use a ban to prevent all dialing",
            )
        }
    };
    control(s, crate::operator_control::PeerControl::Remove { addr }).await
}

async fn control(s: OperatorState, command: crate::operator_control::PeerControl) -> Response {
    let admin = match s.admin() {
        Ok(admin) => admin,
        Err(error) => return *error,
    };
    match admin.peer_control(command).await {
        Ok(result) if result.session_closed.is_some() => Json(result).into_response(),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => super::control_error(error),
    }
}
