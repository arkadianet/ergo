//! Binding the configured listen addresses.
//!
//! A configured address that cannot be bound stops startup: a node that runs
//! on without its API has no health, metrics or shutdown route, and one that
//! runs on without its P2P listener accepts no inbound peers.

use std::net::SocketAddr;

use tokio::net::TcpListener;

use crate::config::NodeConfig;
use crate::node::NodeError;

const API_KEY: &str = "[api] bind";
const P2P_KEY: &str = "[peers] bind_addr";

fn bind_error(key: &str, addr: SocketAddr, error: &std::io::Error) -> NodeError {
    format!(
        "cannot listen on {addr} ({key}): {error}. \
         Stop the process that uses this address, or change {key}."
    )
    .into()
}

pub(super) async fn bind_api(addr: SocketAddr) -> Result<(SocketAddr, TcpListener), NodeError> {
    ergo_api::bind(addr)
        .await
        .map_err(|error| bind_error(API_KEY, addr, &error))
}

pub(super) async fn bind_p2p(addr: SocketAddr) -> Result<TcpListener, NodeError> {
    TcpListener::bind(addr)
        .await
        .map_err(|error| bind_error(P2P_KEY, addr, &error))
}

/// Bind every configured address once and release it, before any database is
/// opened or converted, so a taken port is reported at once. The listeners are
/// not kept: a client would otherwise connect and hang until boot completes.
pub(super) async fn check(config: &NodeConfig) -> Result<(), NodeError> {
    // Both are held together so one address given to both keys is caught too.
    let _p2p = match config.bind_addr {
        Some(addr) => Some(bind_p2p(addr).await?),
        None => None,
    };
    let _api = match config.api_bind {
        Some(addr) => Some(bind_api(addr).await?),
        None => None,
    };
    Ok(())
}
