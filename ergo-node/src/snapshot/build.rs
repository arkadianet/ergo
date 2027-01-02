//! Assemble a [`NodeSnapshot`](super::NodeSnapshot) from [`SnapshotParts`](super::SnapshotParts):
//! sync-state classification, per-peer DTO projection, and the
//! health-status overlay (rejecting / wedged / sync-derived).

use std::time::Instant;

use ergo_api::types::{
    hex32, ApiFullBlockRef, ApiHeaderRef, ApiHealth, ApiInfo, ApiMempoolSummary, ApiPeer,
    ApiStatus, ApiSyncStatus, ApiTip, HealthStatus, SyncStateLabel,
};
use ergo_p2p::peer::{ConnectionState, Direction, PeerInfo};
use ergo_ser::difficulty::decode_compact_bits;

use super::{NodeSnapshot, SnapshotParts};

/// Time threshold for `/health`'s stall detection. If the best full
/// block height has not advanced within this window AND we are not at
/// tip, `/health` returns 503.
const STALL_THRESHOLD_SECS: u64 = 120;

/// Tolerance for declaring "at tip": full-block tip within this many
/// blocks of the best known header tip.
pub(crate) const AT_TIP_GAP: u32 = 2;

pub(super) fn build_snapshot(
    p: SnapshotParts<'_>,
    info: ApiInfo,
    last_progress_age_ms: u64,
    header_wait_age_ms: u64,
) -> NodeSnapshot {
    let gap = p
        .best_header_height
        .saturating_sub(p.best_full_block_height);
    // Headers still have to reach a height peers report. Without such a
    // height, or once the header chain is synced, a quiet header tip is normal.
    let header_wait_age_ms = (!p.headers_chain_synced
        && p.best_header_height > 0
        && peers_are_ahead(
            &p.peer_sync,
            p.best_header_height.saturating_add(AT_TIP_GAP),
        ))
    .then_some(header_wait_age_ms);
    let sync_state = classify(
        p.peer_count,
        p.headers_chain_synced,
        gap,
        last_progress_age_ms,
        header_wait_age_ms,
    );

    // n_bits is resolved by the publisher (carry-forward on read failure),
    // so `unwrap_or(0)` here only hits the pre-first-publish path.
    let best_header_n_bits = p.best_header_n_bits.unwrap_or(0);
    let best_full_block_n_bits = p.best_full_block_n_bits.unwrap_or(0);
    let best_header = ApiHeaderRef {
        height: p.best_header_height,
        header_id: hex32(&p.best_header_id),
        parent_id: hex32(&p.best_header_parent_id),
        timestamp_unix_ms: p.best_header_timestamp_ms,
        n_bits: best_header_n_bits,
        difficulty: decode_compact_bits(best_header_n_bits).to_string(),
    };
    let best_full_block = ApiFullBlockRef {
        height: p.best_full_block_height,
        header_id: hex32(&p.best_full_block_id),
        parent_id: hex32(&p.best_full_block_parent_id),
        timestamp_unix_ms: p.best_full_block_timestamp_ms,
        state_root_avl: hex::encode(p.state_digest),
        n_bits: best_full_block_n_bits,
        difficulty: decode_compact_bits(best_full_block_n_bits).to_string(),
    };

    // Retain the rejection for diagnosis, but stop treating it as an active
    // fault once committed blocks pass its height or a sibling applies there.
    // At equal height the applied tip is the chain-index ID. Elapsed time or
    // downloaded headers alone never establish recovery. A rollback below
    // that height makes the rejection unresolved again.
    let rejecting = p.last_block_apply_error.as_ref().is_some_and(|error| {
        error.height == 0
            || p.best_full_block_height < error.height
            || (p.best_full_block_height == error.height
                && hex32(&p.best_full_block_id) == error.block_id)
    });
    // Terminal deep-fork wedge: strictly worse than Rejecting (nothing can
    // ever apply again without a resync), so it wins the overlay.
    let wedged = p.sync_wedged.is_some();
    let status = ApiStatus {
        sync_state,
        peer_count: p.peer_count,
        best_header_height: p.best_header_height,
        best_full_block_height: p.best_full_block_height,
        headers_ahead_of_full_blocks: gap,
        mempool_size: p.mempool_size,
        snapshot_age_ms: 0,
        bootstrap: p.bootstrap.clone(),
        last_block_apply_error: p.last_block_apply_error.clone(),
        block_apply_errors_total: p.block_apply_errors_total,
        storage_errors_state_total: p.storage_errors_state_total,
        storage_errors_indexer_total: p.storage_errors_indexer_total,
        storage_errors_peers_total: p.storage_errors_peers_total,
        last_storage_error: p.last_storage_error.clone(),
        sync_wedged: p.sync_wedged.clone(),
        shadow: p.shadow.clone(),
        mempool_tx_requested_total: p.mempool_tx_requested_total,
        mempool_peer_tx_admitted_total: p.mempool_peer_tx_admitted_total,
        mempool_peer_tx_rejected_total: p.mempool_peer_tx_rejected_total,
        reorgs_total: p.reorgs.total,
        last_reorg_depth: p.reorgs.reorgs.first().map(|r| r.depth),
        last_reorg_unix_ms: p.reorgs.reorgs.first().map(|r| r.unix_ms),
        // Filled live by SnapshotReadState::status() from ApplyPhaseMetrics.
        apply_in_progress: false,
        last_apply_duration_ms: 0,
        last_applied_height: 0,
        last_apply_age_ms: None,
        // Live-telemetry overlays (issue #266): filled per-request by
        // SnapshotReadState::status() from the starvation-free sampler;
        // None/false here means "no sampler wired" and `/metrics` falls
        // back to snapshot-sourced values.
        rss_kb_live: None,
        uptime_seconds_live: None,
        apply_age_ms: None,
        apply_wedged: false,
        // Storage probes run in the background sampler; requests read its
        // cached sample. These fields stay absent from the published snapshot.
        state_db_bytes: None,
        index_db_bytes: None,
        disk_free_bytes: None,
        disk_total_bytes: None,
    };

    let tip = ApiTip {
        best_header: best_header.clone(),
        best_full_block: best_full_block.clone(),
        headers_ahead_of_full_blocks: gap,
    };

    let sync = ApiSyncStatus {
        headers_chain_synced: p.headers_chain_synced,
        best_header_height: p.best_header_height,
        best_full_block_height: p.best_full_block_height,
        gap,
        download_window: p.download_window,
        pending_blocks: p.pending_blocks,
        recovery_done: p.recovery_done,
    };

    let peers = p
        .peers
        .iter()
        .map(|pi| project_peer(pi, p.snapshot_built_at, &p.peer_sync))
        .collect();

    let mempool = ApiMempoolSummary {
        size: p.mempool_size,
        total_bytes: p.mempool_total_bytes,
        capacity_count: p.mempool_capacity_count,
        capacity_bytes: p.mempool_capacity_bytes,
        revalidation_pending: p.mempool_revalidation_pending,
    };

    let health_status = if wedged {
        HealthStatus::Wedged
    } else if rejecting {
        HealthStatus::Rejecting
    } else {
        match sync_state {
            SyncStateLabel::Disconnected => HealthStatus::Disconnected,
            SyncStateLabel::Stalled => HealthStatus::Stalled,
            SyncStateLabel::Syncing | SyncStateLabel::AtTip => HealthStatus::Ok,
        }
    };
    let health = ApiHealth {
        status: health_status,
        behind: gap,
        last_progress_age_ms,
        peer_count: p.peer_count,
    };

    let _ = p.now_unix_ms;
    NodeSnapshot {
        publication_sequence: 0,
        gauges: p.sync_gauges,
        info,
        status,
        tip,
        sync,
        peers,
        mempool,
        mempool_transactions: std::sync::Arc::new(p.mempool_transactions),
        health,
        produced_at: p.snapshot_built_at,
        best_header_score: p.best_header_score,
        best_full_block_score: p.best_full_block_score,
        genesis_block_id: p.genesis_block_id,
        last_seen_message_unix_ms: p.last_seen_message_unix_ms,
        last_mempool_update_unix_ms: p.last_mempool_update_unix_ms,
        active_params: p.active_params,
        pool_outputs: p.pool_outputs,
        pool_inputs: p.pool_inputs,
        pool_full_txs: p.pool_full_txs,
        peer_sync: p.peer_sync,
        delivery_counts: p.delivery_counts,
        banned_ips: p.banned_ips,
        recent_blocks: p.recent_blocks,
        events: p.events,
        reorgs: p.reorgs,
        max_peer_height: p.max_peer_height,
        mining_enabled: p.mining_enabled,
        snapshot_manifests: p.snapshot_manifests,
    }
}

/// Whether most peers that sent a tip header report one above `height`. One
/// peer's claim does not decide it, unless it is the only one.
fn peers_are_ahead(
    peer_sync: &std::collections::HashMap<std::net::SocketAddr, super::PeerSyncProjection>,
    height: u32,
) -> bool {
    let (mut ahead, mut reported) = (0usize, 0usize);
    for peer in peer_sync.values() {
        if peer.height_source == Some("reported_header") {
            reported += 1;
            ahead += usize::from(peer.peer_height.is_some_and(|h| h > height));
        }
    }
    ahead * 2 > reported
}

/// `last_progress_age_ms` is the age of the last applied block, or of any
/// bootstrap or header progress before the first one. `header_wait_age_ms` is
/// the age of the last header or snapshot-bootstrap progress while peers are
/// known to have more headers; it is
/// checked on its own because a node whose blocks have caught up with a stuck
/// header chain has no gap to show.
fn classify(
    peer_count: u32,
    headers_synced: bool,
    gap: u32,
    last_progress_age_ms: u64,
    header_wait_age_ms: Option<u64>,
) -> SyncStateLabel {
    if peer_count == 0 {
        return SyncStateLabel::Disconnected;
    }
    let overdue = |age_ms: u64| age_ms / 1000 >= STALL_THRESHOLD_SECS;
    if (overdue(last_progress_age_ms) && gap > AT_TIP_GAP)
        || header_wait_age_ms.is_some_and(overdue)
    {
        return SyncStateLabel::Stalled;
    }
    if headers_synced && gap <= AT_TIP_GAP {
        SyncStateLabel::AtTip
    } else {
        SyncStateLabel::Syncing
    }
}

fn project_peer(
    pi: &PeerInfo,
    now: Instant,
    peer_sync: &std::collections::HashMap<std::net::SocketAddr, super::PeerSyncProjection>,
) -> ApiPeer {
    let addr = pi.addr.to_string();
    let direction = match pi.direction {
        Direction::Inbound => ergo_api::types::ApiPeerDirection::Inbound,
        Direction::Outbound => ergo_api::types::ApiPeerDirection::Outbound,
    };
    let state = match pi.state {
        ConnectionState::Connecting => ergo_api::types::ApiPeerState::Connecting,
        ConnectionState::Handshaking => ergo_api::types::ApiPeerState::Handshaking,
        ConnectionState::Active => ergo_api::types::ApiPeerState::Active,
        ConnectionState::Degraded => ergo_api::types::ApiPeerState::Degraded,
        ConnectionState::Disconnected => ergo_api::types::ApiPeerState::Disconnected,
    };
    let (agent, node_name, version) = match &pi.peer_spec {
        Some(spec) => (
            Some(spec.agent_name.clone()),
            Some(spec.node_name.clone()),
            Some(spec.version.to_string()),
        ),
        None => (None, None, None),
    };
    // Parsed-but-previously-dropped peer identity from the handshake
    // PeerSpec: the advertised REST URL feature and the declared public
    // address. Both are observability/identity only — never fed into sync
    // or scoring. Surfaced on the native peer DTO; the legacy
    // `/peers/connected` Scala-compat surface is intentionally left as-is.
    let (rest_api_url, declared_address) = match &pi.peer_spec {
        Some(spec) => (
            spec.features.iter().find_map(|f| match f {
                ergo_p2p::handshake::PeerFeature::RestApiUrl { url } => Some(url.clone()),
                _ => None,
            }),
            spec.declared_address
                .as_ref()
                .and_then(format_declared_address),
        ),
        None => (None, None),
    };
    let connected_seconds = now.saturating_duration_since(pi.connected_at).as_secs();
    let last_seen_seconds = now.saturating_duration_since(pi.last_seen).as_secs();
    // peer_height comes from the per-peer sync-info projection
    // populated by SyncCoordinator::on_sync_info, including the actual
    // height source rather than assuming it from the negotiated version.
    let peer_height = peer_sync.get(&pi.addr).and_then(|s| s.peer_height);
    use ergo_api::types::{ApiPeerDetails, ApiPeerMode};
    use ergo_p2p::handshake::PeerFeature;
    let mut details = ApiPeerDetails {
        last_progress_seconds: now.saturating_duration_since(pi.last_progress).as_secs(),
        effective_score: pi.score.effective_score(now),
        delivery_failure_streak: pi.delivery_failure_streak(),
        preferred_for_downloads: pi.is_connected()
            && pi.score.effective_score(now) < ergo_p2p::peer::DEGRADED_THRESHOLD
            && pi.delivery_failure_streak() < ergo_p2p::peer::DELIVERY_DEGRADE_STREAK,
        connection_setup_ms: pi
            .connection_setup
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64),
        chain_status: peer_sync.get(&pi.addr).map(|s| s.status.to_string()),
        last_sync_seconds: peer_sync.get(&pi.addr).map(|s| s.last_sync_seconds),
        height_source: peer_sync
            .get(&pi.addr)
            .and_then(|s| s.height_source)
            .map(str::to_string),
        sampled_at_unix_ms: super::unix_now_ms(),
        mode: None,
        local_address: None,
        session_id: None,
        network_magic: None,
        feature_ids: Vec::new(),
    };
    if let Some(spec) = &pi.peer_spec {
        for feature in &spec.features {
            let id = match feature {
                PeerFeature::LocalAddress { addr, port } => {
                    details.local_address = u16::try_from(*port).ok().map(|port| {
                        std::net::SocketAddr::new(std::net::Ipv4Addr::from(*addr).into(), port)
                            .to_string()
                    });
                    ergo_p2p::handshake::FEATURE_LOCAL_ADDRESS
                }
                PeerFeature::SessionId { magic, session_id } => {
                    details.session_id = Some(session_id.to_string());
                    details.network_magic = Some(hex::encode(magic));
                    ergo_p2p::handshake::FEATURE_SESSION_ID
                }
                PeerFeature::RestApiUrl { .. } => ergo_p2p::handshake::FEATURE_REST_API_URL,
                PeerFeature::Mode {
                    state_type,
                    verify_tx,
                    nipopow,
                    blocks_to_keep,
                } => {
                    details.mode = Some(ApiPeerMode {
                        state_type: *state_type,
                        verifies_transactions: *verify_tx,
                        nipopow_bootstrap: *nipopow,
                        blocks_to_keep: *blocks_to_keep,
                    });
                    ergo_p2p::handshake::FEATURE_MODE
                }
                PeerFeature::P2pExtensions(_) => ergo_p2p::handshake::FEATURE_P2P_EXTENSIONS,
                PeerFeature::Unknown { feature_id, .. } => *feature_id,
            };
            details.feature_ids.push(id);
        }
    }
    ApiPeer {
        addr,
        direction,
        state,
        score: pi.score.raw_score(),
        agent,
        node_name,
        version,
        sync_version: format!("{:?}", pi.sync_version),
        connected_seconds,
        last_seen_seconds,
        // Cumulative post-handshake framed bytes, counted at the per-peer
        // I/O task's transport boundary (ergo-p2p PeerInfo shared counters).
        bytes_in: Some(pi.bytes_in()),
        bytes_out: Some(pi.bytes_out()),
        peer_height,
        rest_api_url,
        declared_address,
        details: Some(details),
        network: None,
    }
}

/// Format a handshake-declared address (`addr` bytes + wire `u32` port) as
/// an `ip:port` string, or `None` when the advertised value is malformed.
/// Handles the two valid Ergo declared-address byte widths — 4 (IPv4) and
/// 16 (IPv6); any other width yields `None` rather than a misparsed address.
///
/// `declared_address` is peer-influenced and untrusted: the wire port is a
/// `u32` (see `handshake.rs`), so a hostile/buggy peer can advertise a value
/// outside the valid `u16` port range (e.g. `65536`). Rather than silently
/// truncate it with `as u16` — which would fabricate a wrong `:0` — an
/// out-of-range port yields `None`: better to omit an untrusted address than
/// to surface one that was never real. `Scala`'s declared address is an
/// `InetSocketAddress`; the in-range case renders the same `host:port` shape.
fn format_declared_address(d: &ergo_p2p::handshake::DeclaredAddress) -> Option<String> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let ip: std::net::IpAddr = match d.addr.len() {
        4 => {
            let b: [u8; 4] = d.addr[..4].try_into().expect("len checked == 4");
            std::net::IpAddr::V4(Ipv4Addr::from(b))
        }
        16 => {
            let b: [u8; 16] = d.addr[..16].try_into().expect("len checked == 16");
            std::net::IpAddr::V6(Ipv6Addr::from(b))
        }
        // Non-standard width: omit rather than fabricate a misparsed address.
        _ => return None,
    };
    // Reject (omit) a port outside the valid u16 range instead of truncating.
    let port = u16::try_from(d.port).ok()?;
    Some(std::net::SocketAddr::new(ip, port).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_details_keep_precise_identity_and_observed_health() {
        use ergo_p2p::handshake::{PeerFeature, PeerSpec, Version};
        let start = Instant::now();
        let mut peer = PeerInfo::new_outbound("8.8.8.8:9030".parse().unwrap(), start);
        peer.complete_handshake(
            PeerSpec {
                agent_name: "client".into(),
                node_name: "name".into(),
                version: Version::CURRENT,
                declared_address: None,
                features: vec![
                    PeerFeature::SessionId {
                        magic: [1, 0, 2, 4],
                        session_id: i64::MAX,
                    },
                    PeerFeature::Mode {
                        state_type: 1,
                        verify_tx: true,
                        nipopow: Some(1),
                        blocks_to_keep: 1024,
                    },
                    PeerFeature::LocalAddress {
                        addr: [10, 0, 0, 2],
                        port: 9030,
                    },
                    PeerFeature::Unknown {
                        feature_id: 250,
                        data: vec![9],
                    },
                ],
            },
            start + std::time::Duration::from_millis(120),
        )
        .unwrap();
        for _ in 0..ergo_p2p::peer::DELIVERY_DEGRADE_STREAK {
            peer.note_delivery_outcome(false);
        }
        let observations = std::collections::HashMap::from([(
            peer.addr,
            super::super::PeerSyncProjection {
                status: "Older",
                peer_height: Some(123),
                height_source: Some("reported_header"),
                last_sync_seconds: 3,
            },
        )]);
        let api = project_peer(
            &peer,
            start + std::time::Duration::from_secs(10),
            &observations,
        );
        let detail = api.details.unwrap();
        assert_eq!(detail.session_id.as_deref(), Some("9223372036854775807"));
        assert_eq!(detail.network_magic.as_deref(), Some("01000204"));
        assert_eq!(detail.connection_setup_ms, Some(120));
        assert_eq!(detail.last_progress_seconds, 9);
        assert!(!detail.preferred_for_downloads);
        assert_eq!(detail.chain_status.as_deref(), Some("Older"));
        assert_eq!(detail.last_sync_seconds, Some(3));
        assert_eq!(detail.height_source.as_deref(), Some("reported_header"));
        assert_eq!(detail.feature_ids, vec![3, 16, 2, 250]);
        assert_eq!(detail.local_address.as_deref(), Some("10.0.0.2:9030"));
        let mode = detail.mode.unwrap();
        assert_eq!(mode.state_type, 1);
        assert_eq!(mode.blocks_to_keep, 1024);
        assert!(mode.verifies_transactions);
    }

    #[test]
    fn project_peer_surfaces_byte_counters() {
        use std::collections::HashMap;
        // The snapshot must surface exactly the counters the per-peer I/O
        // task increments: project_peer reads the same Arc-backed PeerInfo
        // whose byte_counters() handle we bump here.
        let pi = ergo_p2p::peer::PeerInfo::new_outbound(
            "127.0.0.1:9030".parse().unwrap(),
            std::time::Instant::now(),
        );
        let (cin, cout) = pi.byte_counters();
        cin.fetch_add(42, std::sync::atomic::Ordering::Relaxed);
        cout.fetch_add(7, std::sync::atomic::Ordering::Relaxed);

        let api = project_peer(&pi, std::time::Instant::now(), &HashMap::new());
        assert_eq!(api.bytes_in, Some(42));
        assert_eq!(api.bytes_out, Some(7));
    }

    /// `ApiPeer` surfaces the parsed-but-previously-dropped peer identity:
    /// the `RestApiUrl` handshake feature → `rest_api_url`, and the
    /// `PeerSpec.declared_address` → `declared_address` (`ip:port`). Both
    /// are `None` when the spec carries neither.
    #[test]
    fn project_peer_surfaces_rest_url_and_declared_address() {
        use ergo_p2p::handshake::{DeclaredAddress, PeerFeature, PeerSpec, Version};
        use std::collections::HashMap;

        let mut pi = ergo_p2p::peer::PeerInfo::new_outbound(
            "127.0.0.1:9030".parse().unwrap(),
            std::time::Instant::now(),
        );
        pi.peer_spec = Some(PeerSpec {
            agent_name: "ergoref".into(),
            version: Version {
                major: 5,
                minor: 0,
                patch: 0,
            },
            node_name: "node".into(),
            declared_address: Some(DeclaredAddress {
                addr: vec![203, 0, 113, 9],
                port: 9030,
            }),
            features: vec![PeerFeature::RestApiUrl {
                url: "http://203.0.113.9:9053".into(),
            }],
        });

        let api = project_peer(&pi, std::time::Instant::now(), &HashMap::new());
        assert_eq!(
            api.rest_api_url.as_deref(),
            Some("http://203.0.113.9:9053"),
            "RestApiUrl feature must surface on rest_api_url",
        );
        assert_eq!(
            api.declared_address.as_deref(),
            Some("203.0.113.9:9030"),
            "declared address must surface as ip:port",
        );
    }

    /// With no peer_spec (pre-handshake) both new identity fields are
    /// `None` — the absent case the additive serde-skip relies on.
    #[test]
    fn project_peer_identity_fields_none_without_spec() {
        use std::collections::HashMap;
        let pi = ergo_p2p::peer::PeerInfo::new_outbound(
            "127.0.0.1:9030".parse().unwrap(),
            std::time::Instant::now(),
        );
        let api = project_peer(&pi, std::time::Instant::now(), &HashMap::new());
        assert_eq!(api.rest_api_url, None);
        assert_eq!(api.declared_address, None);
        let detail = api.details.unwrap();
        assert!(detail.mode.is_none());
        assert!(detail.connection_setup_ms.is_none());
        assert!(detail.chain_status.is_none());
        assert!(detail.height_source.is_none());
        assert!(!detail.preferred_for_downloads);
    }

    /// The declared port is a peer-advertised wire `u32`.
    /// An in-range port renders `ip:port`; an out-of-range port (> 65535,
    /// malformed/hostile) yields `None` rather than a silently-truncated
    /// `:0`. Fail-first against the old `as u16` cast, where `65536` wrapped
    /// to `0` and surfaced a fabricated `203.0.113.9:0`.
    #[test]
    fn format_declared_address_handles_port_range() {
        use ergo_p2p::handshake::DeclaredAddress;

        // In-range IPv4 → ip:port.
        let v4 = DeclaredAddress {
            addr: vec![203, 0, 113, 9],
            port: 9030,
        };
        assert_eq!(
            format_declared_address(&v4).as_deref(),
            Some("203.0.113.9:9030"),
        );

        // In-range IPv6 → bracketed [ip]:port (SocketAddr's V6 rendering).
        let v6 = DeclaredAddress {
            addr: vec![0; 16],
            port: 9030,
        };
        assert_eq!(format_declared_address(&v6).as_deref(), Some("[::]:9030"));

        // Max valid u16 port still renders.
        let max = DeclaredAddress {
            addr: vec![203, 0, 113, 9],
            port: 65535,
        };
        assert_eq!(
            format_declared_address(&max).as_deref(),
            Some("203.0.113.9:65535"),
        );

        // Out-of-range port (one past u16::MAX) → None, NOT a truncated `:0`.
        let bad = DeclaredAddress {
            addr: vec![203, 0, 113, 9],
            port: 65536,
        };
        assert_eq!(
            format_declared_address(&bad),
            None,
            "out-of-range declared port must be omitted, not truncated to :0",
        );

        // Non-standard address width also yields None (IPv4/IPv6 only).
        let weird = DeclaredAddress {
            addr: vec![1, 2, 3],
            port: 9030,
        };
        assert_eq!(format_declared_address(&weird), None);
    }

    #[test]
    fn peers_are_ahead_when_most_reported_tips_are() {
        let peers = |heights: &[(u32, &'static str)]| {
            heights
                .iter()
                .enumerate()
                .map(|(n, (height, source))| {
                    let addr = std::net::SocketAddr::from(([10, 0, 0, n as u8], 9030));
                    let sync = super::super::PeerSyncProjection {
                        status: "Older",
                        peer_height: Some(*height),
                        height_source: Some(source),
                        last_sync_seconds: 0,
                    };
                    (addr, sync)
                })
                .collect::<std::collections::HashMap<_, _>>()
        };
        const TIP: &str = "reported_header";
        assert!(!peers_are_ahead(&peers(&[]), 100));
        assert!(peers_are_ahead(&peers(&[(200, TIP)]), 100));
        assert!(peers_are_ahead(
            &peers(&[(200, TIP), (201, TIP), (90, TIP)]),
            100
        ));
        assert!(!peers_are_ahead(
            &peers(&[(9_999, TIP), (100, TIP), (99, TIP)]),
            100
        ));
        // A height inferred from our own chain says nothing about the peer's.
        let inferred = [
            (200, TIP),
            (100, "inferred_from_overlap"),
            (100, "inferred_from_overlap"),
        ];
        assert!(peers_are_ahead(&peers(&inferred), 100));
    }

    #[test]
    fn a_header_chain_stuck_below_peers_is_a_stall_without_a_block_gap() {
        let limit = STALL_THRESHOLD_SECS * 1000;
        // Blocks have caught up with the header tip (gap 1) and headers are
        // not synced: only the header clock can tell.
        assert_eq!(
            classify(5, false, 1, limit, None),
            SyncStateLabel::Syncing,
            "no peer is known to be ahead"
        );
        assert_eq!(
            classify(5, false, 1, 0, Some(limit - 1)),
            SyncStateLabel::Syncing
        );
        assert_eq!(
            classify(5, false, 1, 0, Some(limit)),
            SyncStateLabel::Stalled
        );
        assert_eq!(classify(5, true, 1, limit, None), SyncStateLabel::AtTip);
    }

    /// The `/info` u64 difficulty narrowing: the captured Scala mainnet
    /// nBits decodes and fits u64 (oracle value, not self-derived).
    #[test]
    fn difficulty_u64_narrowing_for_scala_mainnet_n_bits() {
        assert_eq!(
            u64::try_from(decode_compact_bits(117_501_863)).unwrap_or(u64::MAX),
            263_500_538_576_896
        );
    }

    /// Difficulty above `u64::MAX` saturates rather than wrapping — the
    /// `/info` u64 is a Scala-surface cap; native `ApiTip` carries the
    /// full-precision String.
    #[test]
    fn difficulty_u64_narrowing_saturates_above_u64() {
        assert_eq!(
            u64::try_from(decode_compact_bits(0x20_ff_ff_ff)).unwrap_or(u64::MAX),
            u64::MAX
        );
    }
}
