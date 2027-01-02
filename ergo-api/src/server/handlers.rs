//! Handlers outside the native API: the Prometheus `/metrics` exposition and
//! the Scala-compatible `/node/shutdown` and `/peers/connect` writes.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

use crate::traits::{NodeAdmin, NodeReadState};

/// Prometheus-text exposition derived from the same `NodeReadState`
/// DTOs the operator API already serves. No new node state — every
/// metric is a projection of `status()` + `mempool_summary()` +
/// `info()`. Always at `/metrics` on the operator API; bind the
/// API to loopback (or behind a reverse proxy with auth) before
/// scraping over a network.
pub(super) async fn metrics_handler(State(read): State<Arc<dyn NodeReadState>>) -> Response {
    let info = read.info();
    let status = read.status();
    let mempool = read.mempool_summary();
    // Live subsystem gauges (issue #257): delivery-tracker depths, orphan
    // buffer, ban/address-book counts, mining verdict counters, RSS.
    let g = read.sync_gauges();

    let body = format!(
        "\
# HELP ergo_node_uptime_seconds Seconds since node start.
# TYPE ergo_node_uptime_seconds gauge
ergo_node_uptime_seconds {uptime}
# HELP ergo_node_best_header_height Best header chain height.
# TYPE ergo_node_best_header_height gauge
ergo_node_best_header_height {bh}
# HELP ergo_node_best_full_block_height Best full-block chain height.
# TYPE ergo_node_best_full_block_height gauge
ergo_node_best_full_block_height {bfb}
# HELP ergo_node_sync_gap Headers ahead of full blocks (catch-up gap).
# TYPE ergo_node_sync_gap gauge
ergo_node_sync_gap {gap}
# HELP ergo_node_peer_count Connected peers (handshaked).
# TYPE ergo_node_peer_count gauge
ergo_node_peer_count {peers}
# HELP ergo_node_mempool_size Pooled transactions.
# TYPE ergo_node_mempool_size gauge
ergo_node_mempool_size {pool_size}
# HELP ergo_node_mempool_bytes Pooled-transaction byte total.
# TYPE ergo_node_mempool_bytes gauge
ergo_node_mempool_bytes {pool_bytes}
# HELP ergo_node_mempool_capacity_count Configured pool capacity (count).
# TYPE ergo_node_mempool_capacity_count gauge
ergo_node_mempool_capacity_count {cap_count}
# HELP ergo_node_mempool_capacity_bytes Configured pool capacity (bytes).
# TYPE ergo_node_mempool_capacity_bytes gauge
ergo_node_mempool_capacity_bytes {cap_bytes}
# HELP ergo_node_mempool_revalidation_pending Demoted txs pending revalidation.
# TYPE ergo_node_mempool_revalidation_pending gauge
ergo_node_mempool_revalidation_pending {revalidating}
# HELP ergo_node_snapshot_age_ms Snapshot age — how stale the read view is.
# TYPE ergo_node_snapshot_age_ms gauge
ergo_node_snapshot_age_ms {snap_age}
# HELP ergo_node_block_apply_errors_total Block-apply rejections since node start.
# TYPE ergo_node_block_apply_errors_total counter
ergo_node_block_apply_errors_total {apply_errs}
# HELP ergo_node_storage_errors_state_total Redb/persist failures surfaced from the state store since node start.
# TYPE ergo_node_storage_errors_state_total counter
ergo_node_storage_errors_state_total {storage_errors_state}
# HELP ergo_node_storage_errors_indexer_total File I/O failures opening or following the index since node start.
# TYPE ergo_node_storage_errors_indexer_total counter
ergo_node_storage_errors_indexer_total {storage_errors_indexer}
# HELP ergo_node_storage_errors_peers_total Redb/persist failures surfaced from the peer address book since node start.
# TYPE ergo_node_storage_errors_peers_total counter
ergo_node_storage_errors_peers_total {storage_errors_peers}
# HELP ergo_node_sync_wedged Terminal deep-fork wedge (1 = resync required).
# TYPE ergo_node_sync_wedged gauge
ergo_node_sync_wedged {wedged}
# HELP ergo_node_mempool_tx_requested_total Unconfirmed-tx ids requested from peers since node start.
# TYPE ergo_node_mempool_tx_requested_total counter
ergo_node_mempool_tx_requested_total {tx_requested}
# HELP ergo_node_mempool_peer_tx_admitted_total Peer-sourced txs admitted to the mempool since node start.
# TYPE ergo_node_mempool_peer_tx_admitted_total counter
ergo_node_mempool_peer_tx_admitted_total {peer_tx_admitted}
# HELP ergo_node_mempool_peer_tx_rejected_total Peer-sourced txs rejected by admission since node start.
# TYPE ergo_node_mempool_peer_tx_rejected_total counter
ergo_node_mempool_peer_tx_rejected_total {peer_tx_rejected}
# HELP ergo_node_reorg_total Tip-replacement reorgs detected since node start.
# TYPE ergo_node_reorg_total counter
ergo_node_reorg_total {reorgs_total}
# HELP ergo_node_last_reorg_depth Depth of the most recent retained reorg (0 if none).
# TYPE ergo_node_last_reorg_depth gauge
ergo_node_last_reorg_depth {last_reorg_depth}
# HELP ergo_node_last_reorg_age_ms Age of the most recent retained reorg in ms (-1 if none).
# TYPE ergo_node_last_reorg_age_ms gauge
ergo_node_last_reorg_age_ms {last_reorg_age_ms}
# HELP ergo_node_apply_in_progress 1 while a full-block process_block is running on the action loop.
# TYPE ergo_node_apply_in_progress gauge
ergo_node_apply_in_progress {apply_in_progress}
# HELP ergo_node_apply_age_ms Wall-clock age of the CURRENTLY running full-block apply in ms (-1 = idle). Sampled by the starvation-free telemetry thread, so it advances even when the apply has starved the runtime (issue #266).
# TYPE ergo_node_apply_age_ms gauge
ergo_node_apply_age_ms {apply_age_ms}
# HELP ergo_node_apply_wedged 1 when the currently running full-block apply has exceeded the wall-clock wedge threshold — sampled by a thread nothing on the runtime can starve (issue #266). Not the terminal deep-fork wedge (ergo_node_sync_wedged).
# TYPE ergo_node_apply_wedged gauge
ergo_node_apply_wedged {apply_wedged}
# HELP ergo_node_last_apply_duration_ms Wall ms of the last finished full-block apply attempt.
# TYPE ergo_node_last_apply_duration_ms gauge
ergo_node_last_apply_duration_ms {last_apply_duration_ms}
# HELP ergo_node_last_applied_height Height of the last successful full-block apply (0 if none).
# TYPE ergo_node_last_applied_height gauge
ergo_node_last_applied_height {last_applied_height}
# HELP ergo_node_last_apply_age_ms Age of the last finished apply attempt in ms (-1 if none).
# TYPE ergo_node_last_apply_age_ms gauge
ergo_node_last_apply_age_ms {last_apply_age_ms}
# HELP ergo_dl_inflight Modifier ids with an outstanding delivery request.
# TYPE ergo_dl_inflight gauge
ergo_dl_inflight {dl_inflight}
# HELP ergo_dl_peers_inflight Peers owning at least one in-flight request.
# TYPE ergo_dl_peers_inflight gauge
ergo_dl_peers_inflight {dl_peers_inflight}
# HELP ergo_dl_received Recently-received id FIFO size (duplicate suppression).
# TYPE ergo_dl_received gauge
ergo_dl_received {dl_received}
# HELP ergo_dl_late_acceptable Late-acceptance allowances (M-7 leak indicator).
# TYPE ergo_dl_late_acceptable gauge
ergo_dl_late_acceptable {dl_late_acceptable}
# HELP ergo_dl_recently_released Released-shadow TTL entries.
# TYPE ergo_dl_recently_released gauge
ergo_dl_recently_released {dl_recently_released}
# HELP ergo_orphan_groups Distinct orphan header id groups buffered.
# TYPE ergo_orphan_groups gauge
ergo_orphan_groups {orphan_groups}
# HELP ergo_orphan_headers Total buffered orphan header entries.
# TYPE ergo_orphan_headers gauge
ergo_orphan_headers {orphan_headers}
# HELP ergo_bans Live ban entries.
# TYPE ergo_bans gauge
ergo_bans {bans}
# HELP ergo_known_addrs Address-book pool size.
# TYPE ergo_known_addrs gauge
ergo_known_addrs {known_addrs}
# HELP ergo_p2p_block_reply_wire_bytes_total Framed bytes of eligible block replies, including plain replies.
# TYPE ergo_p2p_block_reply_wire_bytes_total counter
ergo_p2p_block_reply_wire_bytes_total{{direction=\"in\"}} {wire_bytes_in}
ergo_p2p_block_reply_wire_bytes_total{{direction=\"out\"}} {wire_bytes_out}
# HELP ergo_p2p_block_reply_saved_bytes_total Bytes saved against standard framing for the same block replies.
# TYPE ergo_p2p_block_reply_saved_bytes_total counter
ergo_p2p_block_reply_saved_bytes_total{{direction=\"in\"}} {saved_bytes_in}
ergo_p2p_block_reply_saved_bytes_total{{direction=\"out\"}} {saved_bytes_out}
# HELP ergo_p2p_block_reply_compressed_total Eligible block replies sent or received compressed.
# TYPE ergo_p2p_block_reply_compressed_total counter
ergo_p2p_block_reply_compressed_total{{direction=\"in\"}} {compressed_in}
ergo_p2p_block_reply_compressed_total{{direction=\"out\"}} {compressed_out}
# HELP ergo_p2p_block_reply_plain_total Eligible block replies sent or received uncompressed.
# TYPE ergo_p2p_block_reply_plain_total counter
ergo_p2p_block_reply_plain_total{{direction=\"in\"}} {plain_in}
ergo_p2p_block_reply_plain_total{{direction=\"out\"}} {plain_out}
# HELP ergo_solutions_accepted_total Mining solutions accepted since boot.
# TYPE ergo_solutions_accepted_total counter
ergo_solutions_accepted_total {solutions_accepted}
# HELP ergo_solutions_invalid_pow_total Solutions rejected as invalid PoW since boot.
# TYPE ergo_solutions_invalid_pow_total counter
ergo_solutions_invalid_pow_total {solutions_invalid_pow}
# HELP ergo_solutions_stale_parent_total Solutions rejected as stale parent since boot.
# TYPE ergo_solutions_stale_parent_total counter
ergo_solutions_stale_parent_total {solutions_stale_parent}
# HELP ergo_rss_kb Resident memory, KiB (working set on Windows; 0 if unavailable).
# TYPE ergo_rss_kb gauge
ergo_rss_kb {rss_kb}
# HELP ergo_state_db_bytes On-disk size of state.redb (0 when absent).
# TYPE ergo_state_db_bytes gauge
ergo_state_db_bytes {state_db_bytes}
# HELP ergo_index_db_bytes Bytes in the published index files or previous table database (0 when unavailable).
# TYPE ergo_index_db_bytes gauge
ergo_index_db_bytes {index_db_bytes}
# HELP ergo_disk_free_bytes Free bytes on the filesystem holding the data dir (0 when undetermined).
# TYPE ergo_disk_free_bytes gauge
ergo_disk_free_bytes {disk_free_bytes}
# HELP ergo_disk_total_bytes Total bytes on the filesystem holding the data dir (0 when undetermined).
# TYPE ergo_disk_total_bytes gauge
ergo_disk_total_bytes {disk_total_bytes}
",
        uptime = status
            .uptime_seconds_live
            .unwrap_or(info.uptime_seconds),
        bh = status.best_header_height,
        bfb = status.best_full_block_height,
        gap = status.headers_ahead_of_full_blocks,
        peers = status.peer_count,
        pool_size = mempool.size,
        pool_bytes = mempool.total_bytes,
        cap_count = mempool.capacity_count,
        cap_bytes = mempool.capacity_bytes,
        revalidating = mempool.revalidation_pending,
        snap_age = status.snapshot_age_ms,
        apply_errs = status.block_apply_errors_total,
        storage_errors_state = status.storage_errors_state_total,
        storage_errors_indexer = status.storage_errors_indexer_total,
        storage_errors_peers = status.storage_errors_peers_total,
        wedged = u8::from(status.sync_wedged.is_some()),
        tx_requested = status.mempool_tx_requested_total,
        peer_tx_admitted = status.mempool_peer_tx_admitted_total,
        peer_tx_rejected = status.mempool_peer_tx_rejected_total,
        reorgs_total = status.reorgs_total,
        last_reorg_depth = status.last_reorg_depth.unwrap_or(0),
        last_reorg_age_ms = {
            // Approximate "now" as snapshot build time: status.snapshot_age_ms
            // is how stale the snapshot is relative to wall clock at read.
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            status
                .last_reorg_unix_ms
                .map(|t| now_ms.saturating_sub(t) as i64)
                .unwrap_or(-1)
        },
        apply_in_progress = if status.apply_in_progress { 1 } else { 0 },
        apply_age_ms = status.apply_age_ms.unwrap_or(-1),
        apply_wedged = if status.apply_wedged { 1 } else { 0 },
        last_apply_duration_ms = status.last_apply_duration_ms,
        last_applied_height = status.last_applied_height,
        last_apply_age_ms = status
            .last_apply_age_ms
            .map(|a| a as i64)
            .unwrap_or(-1),
        dl_inflight = g.dl_inflight,
        dl_peers_inflight = g.dl_peers_inflight,
        dl_received = g.dl_received,
        dl_late_acceptable = g.dl_late_acceptable,
        dl_recently_released = g.dl_recently_released,
        orphan_groups = g.orphan_groups,
        orphan_headers = g.orphan_headers,
        bans = g.bans,
        known_addrs = g.known_addrs,
        wire_bytes_in = g.block_replies_in.wire_bytes,
        wire_bytes_out = g.block_replies_out.wire_bytes,
        saved_bytes_in = g.block_replies_in.saved_bytes,
        saved_bytes_out = g.block_replies_out.saved_bytes,
        compressed_in = g.block_replies_in.compressed,
        compressed_out = g.block_replies_out.compressed,
        plain_in = g.block_replies_in.plain,
        plain_out = g.block_replies_out.plain,
        solutions_accepted = g.solutions_accepted,
        solutions_invalid_pow = g.solutions_invalid_pow,
        solutions_stale_parent = g.solutions_stale_parent,
        rss_kb = status.rss_kb_live.unwrap_or(g.rss_kb),
        state_db_bytes = status.state_db_bytes.unwrap_or(0),
        index_db_bytes = status.index_db_bytes.unwrap_or(0),
        disk_free_bytes = status.disk_free_bytes.unwrap_or(0),
        disk_total_bytes = status.disk_total_bytes.unwrap_or(0),
    );

    // Shadow-validation series — emitted only when the mode is enabled, so
    // "absent" and "quiet" stay distinguishable in Prometheus.
    let body = match &status.shadow {
        Some(sh) => format!(
            "{body}\
# HELP ergo_node_shadow_divergence_total Confirmed shadow divergences vs the reference node since start.
# TYPE ergo_node_shadow_divergence_total counter
ergo_node_shadow_divergence_total {dv}
# HELP ergo_node_shadow_last_compared_height Highest height a shadow compare completed at.
# TYPE ergo_node_shadow_last_compared_height gauge
ergo_node_shadow_last_compared_height {lc}
# HELP ergo_node_shadow_reference_unreachable 1 when the reference node failed the most recent compare tick.
# TYPE ergo_node_shadow_reference_unreachable gauge
ergo_node_shadow_reference_unreachable {ur}
# HELP ergo_node_shadow_diverged 1 while a confirmed divergence is ACTIVE (latched).
# TYPE ergo_node_shadow_diverged gauge
ergo_node_shadow_diverged {ad}
",
            dv = sh.divergence_total,
            lc = sh.last_compared_height,
            ur = u8::from(!sh.reference_reachable),
            ad = u8::from(sh.diverged.is_some()),
        ),
        None => body,
    };

    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// `POST /node/shutdown` (Scala-compat) and `POST /api/v1/node/shutdown`.
/// Fires the action loop's shutdown signal and returns 202 immediately.
/// The actual drain (UTXO commit, redb close) happens asynchronously in
/// the action loop's existing shutdown path. Operators that need to
/// confirm completion should poll `GET /api/v1/node/readiness` until the
/// connection refuses.
pub(super) async fn shutdown_handler(
    State(admin): State<Arc<dyn NodeAdmin>>,
) -> (StatusCode, &'static str) {
    admin.request_shutdown();
    (StatusCode::ACCEPTED, "shutdown_requested")
}

/// `POST /peers/connect` — Scala `ErgoPeersApiRoute.connect`: the body is
/// a JSON string `"host:port"`; a parse failure is 400; success fires the
/// dial at the node and answers 200 (the JSON string `"OK"`, Scala's
/// `ApiResponse.OK`) without waiting for the dial's outcome. Hostnames
/// resolve asynchronously.
///
/// Deliberate divergences (all saner-direction, behind the api key):
/// Scala 500s on an unresolvable hostname (`InetAddress.getByName`
/// throws) and on regex-valid ports > 65535 — both are 400 here; Scala's
/// unanchored regex mis-truncates hyphenated hostnames and accepts
/// junk-wrapped input — rejected here; IPv6 literals work here, 400 in
/// Scala.
pub(super) async fn peers_connect_handler(
    State(admin): State<Arc<dyn NodeAdmin>>,
    body: axum::body::Bytes,
) -> Response {
    let addr_str = match crate::utils::parse_json_string_body(&body) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    // Fast path: literal ip:port. Fallback: async DNS for hostnames.
    let addr = match addr_str.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => match tokio::net::lookup_host(addr_str.as_str()).await {
            Ok(mut iter) => match iter.next() {
                Some(a) => a,
                None => return crate::utils::bad_request("address resolved to nothing"),
            },
            Err(_) => return crate::utils::bad_request("invalid host:port"),
        },
    };
    admin.connect_to_peer(addr);
    (StatusCode::OK, Json(serde_json::json!("OK"))).into_response()
}
