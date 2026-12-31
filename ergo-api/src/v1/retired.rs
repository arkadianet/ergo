//! Addresses the native API no longer serves.
//!
//! One table names every address that was merged into another, moved or
//! removed. The router answers each with `410`: `moved` and the new address in
//! `error.use`, or `removed` and the reason.

use axum::extract::{MatchedPath, Request};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;

use super::error::{v1_error, Reason, V1Error};

/// What became of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// The new address answers the same question.
    Moved(&'static str),
    /// No native address does; the text says why.
    Removed(&'static str),
}
use Fate::{Moved, Removed};

/// An address without its `/api/v1` prefix, the one method the entry is about
/// (`None` for all others) and what became of it.
#[derive(Debug, Clone, Copy)]
pub struct Retired {
    pub path: &'static str,
    pub method: Option<&'static str>,
    pub fate: Fate,
}

const fn all(path: &'static str, fate: Fate) -> Retired {
    Retired {
        path,
        method: None,
        fate,
    }
}

const NIPOPOW: &str = "nobody used it; the Scala-compatible /nipopow routes serve NiPoPoW proofs";
const PROTOCOLS: &str =
    "a list of a few known protocols is not the job of a node; ?decode=true still decodes their boxes";

/// Every retired address. `{name}` segments are those of the old address.
pub const RETIRED: &[Retired] = &[
    all(
        "/addresses/{address}/boxes",
        Moved("/api/v1/boxes/by-address/{address}"),
    ),
    all(
        "/addresses/{address}/unspent",
        Moved("/api/v1/boxes/by-address/{address}?state=unspent"),
    ),
    all(
        "/batch",
        Removed("nobody used it; send the requests one by one"),
    ),
    all("/blocks/recent", Moved("/api/v1/chain/blocks")),
    all(
        "/boxes/range",
        Removed("the Scala-compatible route GET /blockchain/box/range lists boxes by global index"),
    ),
    all(
        "/boxes/unspent/by-address/{address}",
        Moved("/api/v1/boxes/by-address/{address}?state=unspent"),
    ),
    all(
        "/boxes/unspent/by-ergo-tree",
        Moved("/api/v1/boxes/by-ergo-tree?state=unspent"),
    ),
    all(
        "/boxes/unspent/by-template/{template_hash}",
        Moved("/api/v1/boxes/by-template/{template_hash}?state=unspent"),
    ),
    all(
        "/boxes/unspent/by-token/{token_id}",
        Moved("/api/v1/boxes/by-token/{token_id}?state=unspent"),
    ),
    all("/chain/admission", Moved("/api/v1/wallet-sync/admission")),
    all(
        "/chain/blocks-since",
        Moved("/api/v1/wallet-sync/blocks-since"),
    ),
    all(
        "/chain/blocks/at-height/{height}",
        Moved("/api/v1/chain/blocks/{height}"),
    ),
    all("/chain/boxes/{id}", Moved("/api/v1/wallet-sync/boxes/{id}")),
    all(
        "/chain/headers/at-height/{height}",
        Moved("/api/v1/chain/headers/{height}"),
    ),
    all(
        "/chain/modifiers/{modifier_id}",
        Removed("the Scala-compatible route GET /blocks/modifier/{id} answers it"),
    ),
    all("/chain/snapshot", Moved("/api/v1/wallet-sync/snapshot")),
    all(
        "/chain/spending-context",
        Moved("/api/v1/wallet-sync/spending-context"),
    ),
    all("/chain/tip", Moved("/api/v1/wallet-sync/tip")),
    all(
        "/chain/transactions",
        Moved("/api/v1/wallet-sync/transactions"),
    ),
    all(
        "/chain/wallet-blocks/{height}",
        Moved("/api/v1/wallet-sync/wallet-blocks/{height}"),
    ),
    all(
        "/diagnostics/candidate-build",
        Moved("/api/v1/mining/status"),
    ),
    all("/diagnostics/chain-position", Moved("/api/v1/node/sync")),
    all("/diagnostics/fork-risk", Moved("/api/v1/diagnostics")),
    all("/diagnostics/peer-quality", Moved("/api/v1/diagnostics")),
    all("/diagnostics/tip-health", Moved("/api/v1/diagnostics")),
    all("/difficulty/history", Moved("/api/v1/stats/difficulty")),
    all("/health", Moved("/api/v1/node/readiness")),
    all("/host", Moved("/api/v1/node/host")),
    all("/identity", Moved("/api/v1/node/info")),
    all("/info", Moved("/api/v1/node/info")),
    all("/light/bootstrap-proof", Removed(NIPOPOW)),
    all("/light/headers-interlinks", Removed(NIPOPOW)),
    all(
        "/light/membership-proof",
        Removed("the same proof is at /api/v1/chain/proofs/{header_id}/transactions/{tx_id}"),
    ),
    all("/light/status", Removed(NIPOPOW)),
    all(
        "/mempool/by-address/{address}",
        Moved("/api/v1/mempool/transactions?address={address}"),
    ),
    all(
        "/mempool/by-box-id/{box_id}",
        Moved("/api/v1/mempool/transactions?box={box_id}"),
    ),
    all(
        "/mempool/by-ergo-tree/{ergo_tree}",
        Moved("/api/v1/mempool/transactions?ergo_tree={ergo_tree}"),
    ),
    all(
        "/mempool/by-token-id/{token_id}",
        Moved("/api/v1/mempool/transactions?token={token_id}"),
    ),
    all("/mempool/check", Moved("/api/v1/transactions/check")),
    all("/mempool/submit", Moved("/api/v1/transactions/submit")),
    all("/mining/minerStats", Moved("/api/v1/mining/miner-stats")),
    all(
        "/mining/reward-pubkey",
        Moved("/api/v1/mining/reward-address"),
    ),
    all(
        "/network/blacklisted",
        Moved("/api/v1/network/peers?state=blacklisted"),
    ),
    all(
        "/network/connected",
        Moved("/api/v1/network/peers?state=active"),
    ),
    all("/network/sync-info", Moved("/api/v1/network/peers")),
    all("/network/track-info", Moved("/api/v1/network/peers")),
    all("/node/health", Moved("/api/v1/node/readiness")),
    all("/node/identity", Moved("/api/v1/node/info")),
    all("/node/startup", Moved("/api/v1/node/readiness")),
    all("/node/status", Moved("/api/v1/node/sync")),
    all("/node/tip", Moved("/api/v1/node/sync")),
    all("/node/version", Moved("/api/v1/node/info")),
    all("/peers", Moved("/api/v1/network/peers")),
    all(
        "/prices",
        Removed("it knew one exchange only, and prices are not the job of a node"),
    ),
    all("/protocols", Removed(PROTOCOLS)),
    all("/protocols/{protocol_id}", Removed(PROTOCOLS)),
    all("/protocols/{protocol_id}/state", Removed(PROTOCOLS)),
    all("/script/cost", Moved("/api/v1/script/explain")),
    all(
        "/script/diff",
        Removed("it was a development tool that needed a second node"),
    ),
    all("/script/inspect", Moved("/api/v1/script/explain")),
    all("/script/simulate", Moved("/api/v1/script/explain")),
    all("/stats/emission-schedule", Moved("/api/v1/stats/supply")),
    all("/stats/holders", Moved("/api/v1/tokens/{token_id}/holders")),
    all(
        "/stats/mempool-depth",
        Moved("/api/v1/mempool/summary?history=720"),
    ),
    all("/status", Moved("/api/v1/node/sync")),
    all("/sync", Moved("/api/v1/node/sync")),
    all("/tip", Moved("/api/v1/node/sync")),
    all(
        "/tokens/{token_id}/stats",
        Moved("/api/v1/tokens/{token_id}/holders"),
    ),
    all(
        "/transactions/fee-estimate",
        Moved("/api/v1/mempool/fee-estimate"),
    ),
    all(
        "/transactions/simulate",
        Moved("/api/v1/transactions/check"),
    ),
    all(
        "/transactions/{tx_id}/detail",
        Moved("/api/v1/transactions/{tx_id}"),
    ),
    Retired {
        path: "/votes",
        method: Some("POST"),
        fate: Moved("/api/v1/voting/operator-votes"),
    },
    all("/votes", Moved("/api/v1/voting/votes")),
    all("/votes/history", Moved("/api/v1/voting/history")),
    all("/voting/candidate", Moved("/api/v1/voting/votes")),
];

/// Entries whose old handler is still mounted. `transactions/simulate` goes
/// with the change that gives `transactions/check` its answers; that change
/// empties this list.
pub const STILL_SERVED: &[&str] = &["/transactions/simulate"];

/// The entry for `method` on the matched route `path` (with its prefix).
fn entry(method: &Method, path: &str) -> Option<&'static Retired> {
    let path = path.strip_prefix("/api/v1")?;
    let named = RETIRED.iter().filter(|r| r.path == path);
    named
        .clone()
        .find(|r| r.method == Some(method.as_str()))
        .or_else(|| named.clone().find(|r| r.method.is_none()))
}

async fn gone(request: Request) -> Response {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or_default();
    let Some(retired) = entry(request.method(), path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if WALLET_SYNC
        .iter()
        .any(|part| path.strip_prefix("/api/v1/chain/") == Some(part))
    {
        warn_about_old_daemon();
    }
    match retired.fate {
        Moved(new) => {
            let mut body = V1Error::new(
                Reason::Moved,
                format!("{path} moved in 0.19.0"),
                format!("use {new}; docs/native-api.md lists what changed"),
            );
            body.error.use_instead = Some(new.to_string());
            body.into_response()
        }
        Removed(why) => v1_error(
            Reason::Removed,
            format!("{path} was removed in 0.19.0"),
            why,
        ),
    }
}

/// The old `/api/v1/chain/` addresses only `ergo-walletd` asked.
const WALLET_SYNC: &[&str] = &[
    "admission",
    "blocks-since",
    "boxes/{id}",
    "snapshot",
    "spending-context",
    "tip",
    "transactions",
    "wallet-blocks/{height}",
];

/// Say in the node's log that the wallet daemon is too old, at most once a
/// minute: the daemon itself can only report a failed request.
fn warn_about_old_daemon() {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|error| error.into_inner());
    if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(60)) {
        return;
    }
    *last = Some(std::time::Instant::now());
    tracing::warn!(
        "an ergo-walletd older than 0.19.0 asked this node for the wallet's chain data and got \
         nothing: update ergo-walletd and the node together"
    );
}

/// The router of every retired address.
pub fn retired_router() -> Router {
    let mut paths: Vec<_> = RETIRED
        .iter()
        .map(|r| r.path)
        .filter(|path| !STILL_SERVED.contains(path))
        .collect();
    paths.dedup();
    paths.into_iter().fold(Router::new(), |router, path| {
        router.route(&format!("/api/v1{path}"), any(gone))
    })
}
