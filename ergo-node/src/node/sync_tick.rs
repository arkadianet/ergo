//! Periodic sync-tick driver.
//!
//! Fired every 1 s by the action loop. Owns the six-step sync work
//! cycle:
//!
//! 1. Drain delivery timeouts from the executor.
//! 2. Evict peers that exceeded the per-peer inactivity bound and
//!    apply dial backoff so the dial cycle stops re-trying dead
//!    addresses.
//! 3. If headers caught the tip, advance `best_full_block` by
//!    applying any sequential blocks whose sections are present and
//!    re-request missing sections inside the download window.
//!    Includes a head-of-line hedge for the next-sequential block
//!    when its sections have been inflight > 8 s.
//! 4. Proactive `SyncInfo` fanout on the global IBD/stable cadence
//!    (default 5 s / 15 s) to the Scala `peersToSyncWith` subset —
//!    Step C anchor variant if eligible, otherwise tip-tail payload.
//!    Reciprocal SyncInfo replies (inbound SyncInfo / post-header-
//!    progress) are handled off this tick and keep single-peer IBD fed.
//! 5. Emit the operator heartbeat (always — surfaces stalls).
//! 6. Publish the operator-API snapshot.
//!
//! All state mutation flows through `NodeState`; the helper calls into
//! `flush_actions`, `cleanup_disconnected_peer`, `send_to_peer`, and the
//! sibling `heartbeat` / `snapshot_emit` / `sync_helpers` submodules.

use std::time::{Duration, Instant};

use ergo_p2p::handshake::PeerFeature;
use ergo_p2p::message;
use ergo_p2p::peer::{ConnectionState, PeerId, SyncVersion};
use ergo_primitives::reader::VlqReader;
use ergo_ser::header::read_header;
use ergo_state::{ChainStateRead, HeaderSectionStore};
use ergo_sync::snapshot_bootstrap::BootstrapState;
use tracing::{info, warn};

use super::heartbeat;
use super::snapshot_emit::publish_snapshot;
use super::sync_helpers::try_send_anchor_sync_info;
use super::{cleanup_disconnected_peer, flush_actions, send_to_peer, NodeState};

/// Coordinator recovery walks the persisted header table. An integrity
/// failure there — a row that no longer validates, or chain state pointing
/// at a missing row — is permanent: the same row fails downstream too, and
/// busy-looping would only hide the affected id, so it panics. A plain
/// store error (redb I/O, lock, transaction) is not: the walk is idempotent
/// and `recovery_done` stays unset, so the next tick simply retries.
fn handle_recovery_error(e: ergo_sync::executor::HydrationError) {
    use ergo_sync::executor::HydrationError;
    match e {
        HydrationError::Store(err) => warn!(
            error = %err,
            "recover_coordinator: store error; pending-range recovery retried next tick",
        ),
        fatal @ (HydrationError::HeaderIntegrity { .. }
        | HydrationError::MissingPersistedRow { .. }) => {
            panic!("recover_coordinator: persistent header table integrity failure: {fatal}")
        }
    }
}

/// Cadence for the subsystem-gauge line (audit #257): one structured
/// snapshot per minute gives RSS/leak attribution without flooding.
const GAUGE_INTERVAL: Duration = Duration::from_secs(60);

pub(super) fn handle_sync_tick(state: &mut NodeState) {
    handle_sync_tick_at(state, Instant::now());
}

/// Blocks the applied tip may be behind the best header for the node to spend
/// time on removing sections nobody needs.
const SECTION_REMOVAL_MAX_GAP: u32 = 10;

/// Remove stored sections nobody needs any more, a few per tick: AD proofs that
/// left the kept suffix, duplicate blocks below the rollback window, and blocks
/// an earlier version left below the pruning floor.
fn remove_unneeded_sections(state: &mut NodeState) {
    let chain = state.store.chain_state_meta();
    if chain.best_full_block_height == 0
        || chain
            .best_header_height
            .saturating_sub(chain.best_full_block_height)
            > SECTION_REMOVAL_MAX_GAP
    {
        return;
    }
    let database_path = state.store.database_path().to_owned();
    let Some(store) = state.store.as_utxo_mut() else {
        return;
    };
    let results = [
        (
            "remove_expired_ad_proofs",
            store.remove_expired_ad_proofs(Default::default()),
        ),
        ("remove_block_copies", store.remove_block_copies()),
        (
            "remove_pruned_sections",
            store.remove_pruned_sections(Default::default()),
        ),
    ];
    for (operation, result) in results {
        let Err(error) = result else {
            continue;
        };
        ergo_state::storage_observability::report_storage_failure(
            &ergo_state::storage_observability::StorageFailureContext {
                subsystem: "sync",
                component: "section_retention",
                database_path: Some(&database_path),
                operation,
                best_full_block_height: Some(chain.best_full_block_height),
                best_header_height: Some(chain.best_header_height),
                attempted_height: None,
            },
            &error,
        );
    }
}

/// Assemble and apply the next blocks sequentially, as far as their sections
/// are stored and the executor has time.
fn apply_next_blocks(state: &mut NodeState, now: Instant) {
    state
        .executor
        .try_apply_next_blocks(&mut state.store, &mut state.coordinator, now);
    // Mirror the post-apply prune sentinel into
    // sync_state. Mode 2 / NiPoPoW writers can advance
    // the sentinel even when blocks_to_keep = -1. Only
    // mirror when > 1 so archive nodes don't pay the
    // per-Inv index lookup overhead.
    if let Ok(sentinel) = state.store.read_minimal_full_block_height() {
        if sentinel > 1 {
            state
                .coordinator
                .sync_state_mut()
                .set_prune_sentinel(sentinel);
        }
    }
}

/// Go on applying blocks after the executor stopped for other work, and ask
/// for the sections there is room for now.
pub(super) fn continue_applying(state: &mut NodeState) {
    let now = Instant::now();
    let before = state.store.chain_state_meta().best_full_block_height;
    apply_next_blocks(state, now);
    let after = state.store.chain_state_meta();
    super::maybe_exit_ibd(
        &mut state.store,
        before,
        after.best_full_block_height,
        after.best_header_height,
    );
    let missing = state.executor.request_missing_sections(
        &mut state.coordinator,
        &state.store,
        &state.peer_manager,
        now,
    );
    flush_actions(state, missing);
}

/// Bytes from one peer between two ticks that count as data arriving.
const ARRIVING_BYTES: u64 = 32 * 1024;

/// Drive one sync cycle using a supplied monotonic scheduling timestamp.
pub(super) fn handle_sync_tick_at(state: &mut NodeState, now: Instant) {
    let tick_started = Instant::now();
    maybe_emit_gauges(state, now);
    super::extensions::tick(state, now);
    super::header_ranges::expire(state, now);
    super::keepalive::tick(state, now);
    match state.store.repair_block_files(now) {
        Ok(sections) if !sections.is_empty() => {
            let requests = state.executor.request_block_repair(
                &mut state.coordinator,
                &sections,
                &state.peer_manager,
                now,
            );
            flush_actions(state, requests);
        }
        Ok(_) => {}
        Err(error) => warn!(%error, "could not restore a damaged block frame"),
    }
    if let Err(error) = state.store.collect_block_files(now) {
        let chain = state.store.chain_state_meta();
        ergo_state::storage_observability::report_storage_failure(
            &ergo_state::storage_observability::StorageFailureContext {
                subsystem: "sync",
                component: "section_retention",
                database_path: Some(state.store.database_path()),
                operation: "collect_block_files",
                best_full_block_height: Some(chain.best_full_block_height),
                best_header_height: Some(chain.best_header_height),
                attempted_height: None,
            },
            &error,
        );
    }
    if let ergo_state::StateBackendKind::Digest(store) = &mut state.store {
        if let Err(error) = store.flush_if_due() {
            let chain = store.chain_state();
            ergo_state::storage_observability::report_storage_failure(
                &ergo_state::storage_observability::StorageFailureContext {
                    subsystem: "sync",
                    component: "digest",
                    database_path: Some(store.database_path()),
                    operation: "flush_deferred",
                    best_full_block_height: Some(chain.best_full_block_height),
                    best_header_height: Some(chain.best_header_height),
                    attempted_height: None,
                },
                &error,
            );
        }
    }

    // 0-pre. NiPoPoW bootstrap. Runs BEFORE Mode 2 discovery so the
    // proof apply can complete before snapshot manifest verification
    // needs a canonical header at snapshot_height. No-op
    // unless NiPoPoW bootstrap is enabled and the reducer is active.
    drive_popow_bootstrap(state, now);

    // 0. Mode 2 consume-side discovery fan-out. No-op unless this
    // node was booted with `utxo_bootstrap = true` AND we have no
    // UTXO state yet AND quorum hasn't been reached. Currently
    // wedged behind the activation gate in `validate_runtime_mode_support`
    // — fires for real once part 2j lifts the gate.
    request_snapshots_info_fan_out(state);
    // 0b. Once Selected, drive the manifest-download phase: send
    // GetManifest to a voter, evict silent voters on timeout. Same
    // activation-gated dormancy as the discovery fan-out.
    drive_manifest_request(state, now);
    // 0c. Once ManifestVerified, drive chunk download:
    // initialize ChunkAssembly if needed, fan out chunk requests
    // across quorum voters, expire stalled slots, and when complete
    // hand the bytes to the reconstructor.
    drive_chunk_download(state, now);
    // 0d. Once reconstruction completes, install the snapshot
    // atomically. Re-fetches header.state_root at snapshot_height
    // to catch any reorg that happened between 2g's trust check
    // and now. It takes minutes on a full state, so the status that
    // names the step is published first.
    if state.reconstructed_tree.is_some() {
        publish_snapshot(state, now + tick_started.elapsed());
    }
    install_reconstructed_snapshot(state);
    // 0e. Serve-side: rebuild the cached SnapshotServer when the
    // tip crosses a Scala-aligned snapshot height. Runs for any
    // node with full UTXO state — peers asking for snapshots get
    // the current cached one.
    maybe_rebuild_serve_snapshot(state);

    // 1. Check delivery timeouts. A peer from which data arrives is not idle,
    // even if the message it belongs to is not complete.
    for peer in state.peer_manager.take_receiving(ARRIVING_BYTES) {
        state.coordinator.delivery_mut().note_progress(&peer, now);
    }
    let timeout_actions =
        state
            .executor
            .check_timeouts(&mut state.coordinator, &state.peer_manager, now);
    flush_actions(state, timeout_actions);
    // Transactions move on to the next peer that announced them, here for
    // timeouts and for peers that disconnected since the last tick.
    let refetch_actions = super::refetch_transactions(state, now);
    flush_actions(state, refetch_actions);

    // 2. Evict stale peers
    let evicted = state.peer_manager.evict_timed_out(now);
    if !evicted.is_empty() {
        info!(count = evicted.len(), "evicted stale peers");
    }
    for (addr, was_state) in evicted {
        let actions = state.executor.on_peer_disconnected(
            &addr,
            &mut state.coordinator,
            &state.peer_manager,
            now,
        );
        cleanup_disconnected_peer(state, &addr);
        // A pre-handshake timeout is a dial failure for known addresses
        // too (the peer never got as far as a handshake) — apply backoff
        // so the dial cycle stops re-trying the same dead address every
        // tick.
        //
        // A handshaked peer evicted for making no progress is NOT a dial
        // failure: the address answered, handshaked, and stayed reachable.
        // Counting it would bump `consecutive_failures` and push a
        // perfectly dialable address down the ranking, which is exactly
        // backwards — we want to be free to try it again later.
        if !matches!(
            was_state,
            ConnectionState::Active | ConnectionState::Degraded
        ) {
            state.peer_manager.mark_dial_failed(&addr, now);
        }
        flush_actions(state, actions);
    }

    // 2b. Sweep expired bans (internally cadence-gated to ~hourly; between
    // sweeps this is a cheap no-op). Keeps the ban list and its persisted
    // rows bounded without waiting for a restart.
    let swept = state.peer_manager.sweep_expired_bans(now);
    if swept > 0 {
        info!(count = swept, "swept expired bans");
    }

    // 2.5 Level-triggered headers-synced fallback (deliberate, consensus-safe
    // divergence from Scala). `check_headers_synced` flips the latch only on
    // the edge of validating a header that is *fresh* per `header.isNew`; on an
    // idle/stale tip (common when syncing a quiet testnet from genesis) that
    // edge never fires and the entire block-download pipeline below stays
    // gated off forever. If we have demonstrably caught up to the network —
    // a majority of peers confirm our exact CURRENT tip — start block
    // downloads anyway. Blocks are still fully validated, so this only affects
    // WHEN download begins, never WHAT is accepted.
    let current_best_header_id = state.store.chain_state_meta().best_header_id;
    if state
        .coordinator
        .try_mark_caught_up_to_peers(now, current_best_header_id)
    {
        info!("headers chain synced — caught up to peers (level-triggered fallback)");
    }

    // 2.6 A fresh UTXO node must download from its applied parent at genesis.
    // Repair a header-only floor left by older boot activation and rebuild the
    // pending range after the guarded reset. Applied, snapshot and NiPoPoW
    // stores keep their floors; forward apply owns subsequent pruning. No-op
    // on a valid floor.
    if let Err(e) = super::prune_activation::repair_unapplied_floor_and_rebuild_pending(
        &mut state.store,
        &mut state.executor,
        &mut state.coordinator,
    ) {
        handle_recovery_error(e);
    }

    // 3. Try to apply the next sequential block if sections are available.
    if state.coordinator.sync_state().headers_chain_synced() {
        // Startup recovery bailed with "headers not near tip" when
        // best_header's timestamp was > HEADER_CHAIN_DIFF * block_time
        // stale. Once incoming headers catch up and flip the flag, re-run
        // recovery once so the pending-block queue gets seeded for the
        // header-gap the startup pass skipped. Without this, section
        // requests only go out for tip-adjacent blocks and best_full_block
        // never advances through the gap.
        if !state.executor.recovery_done() {
            match state
                .executor
                .recover_coordinator(&state.store, &mut state.coordinator)
            {
                Ok(recovered) if recovered > 0 => {
                    info!(
                        recovered,
                        "recovered pending blocks after headers caught up"
                    );
                }
                Ok(_) => {}
                Err(e) => handle_recovery_error(e),
            }
        }

        let cs = state.store.chain_state_meta();
        let next_height = cs.best_full_block_height + 1;
        let next_header_height = cs.best_header_height;
        if next_height <= next_header_height
            || cs.best_header_id != cs.best_full_block_id
            || state.executor.chain_check_pending()
        {
            // Successful applies are relayed by flush_actions below,
            // alongside missing-section requests.
            apply_next_blocks(state, now);
        }

        // Also request sections for pending blocks in the download window.
        let missing_actions = state.executor.request_missing_sections(
            &mut state.coordinator,
            &state.store,
            &state.peer_manager,
            now,
        );
        flush_actions(state, missing_actions);

        let tip = state.store.chain_state_meta();
        let hol_h = tip.best_full_block_height;
        state
            .executor
            .release_header_memory(hol_h, tip.best_header_height);

        // The headers latch can also open on a stale chain. Require a recent
        // applied block on the selected branch, independently of durability
        // mode. The index worker waits for its own catch-up before trimming.
        if state.indexer_tip_budget.is_some()
            && hol_h > 0
            && hol_h == tip.best_header_height
            && tip.best_full_block_id == tip.best_header_id
        {
            let timestamp = state
                .store
                .get_header_meta(&tip.best_full_block_id)
                .ok()
                .flatten()
                .map(|m| m.timestamp);
            if super::boot::starts_at_tip(timestamp, crate::snapshot::unix_now_ms()) {
                if let Some((feed, bytes)) = state.indexer_tip_budget.take() {
                    info!(
                        index_layer_bytes = bytes,
                        "chain caught up, reducing file index memory"
                    );
                    feed.lower_memory_limit(bytes);
                }
            }
        }

        // HOL hedge: early-reassign the next sequential block's sections
        // if they've been inflight > 8 s so a slow peer doesn't stall
        // the entire apply pipeline for the full 30 s timeout.
        let hol_actions = state.executor.check_hol_hedges(
            hol_h,
            &mut state.coordinator,
            &state.peer_manager,
            now,
        );
        flush_actions(state, hol_actions);
    }

    // 3b. At the tip, remove a few stored AD proofs that left the kept suffix.
    remove_unneeded_sections(state);

    // 4. Proactive SyncInfo fanout — Scala `sendSync` +
    //    `peersToSyncWith` (ErgoSyncTracker.scala:180-205,
    //    ErgoNodeViewSynchronizer.scala:342-360).
    //
    //    Global cadence: IBD → `sync_interval` (default 5 s), stable →
    //    `sync_interval_stable` (default 15 s). The outer sync_tick
    //    still runs every 1 s for timeouts/HOL/heartbeat; only this
    //    fanout is gated. Peer subset (not all-peer broadcast):
    //    outdated peers, else Unknown + one random Older + all Fork,
    //    each respecting MinSyncInterval (20 s).
    //
    //    Single-peer IBD is kept fed by the reciprocal SyncInfo path
    //    in `on_sync_info` / post-header-progress dispatch — those
    //    bypass both the global cadence and MinSyncInterval.
    // Regime switch: Scala keys stable cadence on `numOfSeniors() == 0`
    // (no Older peers), not on full-block catch-up. Using `has_older_peers`
    // matches that header-sync regime; `is_ibd()` (body backlog) would
    // keep the 5 s tick through the entire post-header block download.
    let broadcast_interval = if state.coordinator.has_older_peers() {
        state.sync_interval
    } else {
        state.sync_interval_stable
    };
    if !super::sync_helpers::popow_blocks_sync_info(state)
        && now.duration_since(state.last_sync_broadcast) >= broadcast_interval
    {
        state.last_sync_broadcast = now;

        let connected: Vec<(PeerId, SyncVersion)> = state
            .peer_manager
            .connected_peers()
            .map(|p| (p.addr, p.sync_version))
            .filter(|(addr, _)| state.registry.peers.contains_key(addr))
            .collect();
        let connected_addrs: Vec<PeerId> = connected.iter().map(|(a, _)| *a).collect();
        let seed = rand::Rng::next_u64(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng));
        let selected = state
            .coordinator
            .peers_to_sync_with(&connected_addrs, now, seed);
        // collect()-then-iter: avoid borrow conflict between
        // coordinator (mark_sync_sent) and peer_manager / registry.
        let peer_list: Vec<(PeerId, SyncVersion)> = connected
            .into_iter()
            .filter(|(addr, _)| selected.contains(addr))
            .collect();
        for (peer_id, sv) in peer_list {
            if super::header_ranges::try_request(state, peer_id, now) {
                continue;
            }
            // Step C path: if eligible, send a single-anchor V1 SyncInfo
            // (Scala interprets as `Fork`, returns up to 400 novel IDs).
            // Otherwise fall back to the standard tip-tail payload.
            // Stamp last_sync_sent / dispatch stats only after a real
            // send — a serialize failure must leave the peer eligible
            // for the next cadence tick (warn + retry), not burn the
            // MinSyncInterval / outdated clocks.
            let sent = if try_send_anchor_sync_info(state, &peer_id, now) {
                true
            } else {
                match ergo_sync::coordinator::build_sync_info_payload(sv, &state.store) {
                    Ok(payload) => {
                        send_to_peer(state, &peer_id, message::CODE_SYNC_INFO, payload);
                        true
                    }
                    Err(e) => {
                        warn!(peer = %peer_id, error = %e, "failed to serialize SyncInfo; skipping send");
                        false
                    }
                }
            };
            if sent {
                state
                    .coordinator
                    .sync_state_mut()
                    .mark_sync_sent(peer_id, now);
                state.coordinator.note_sync_info_dispatched(peer_id);
            }
        }
    }

    // 5. Sample diagnostics after the work they describe. Block draining can
    // take seconds; using the tick-entry time with the post-drain height
    // overstates throughput and dates the API snapshot before its state.
    // Add elapsed work to the supplied clock so simulated scheduling times
    // used by tests remain consistent too.
    let observed_now = now + tick_started.elapsed();
    heartbeat::emit_heartbeat(state, observed_now);

    // 6. Publish operator-API snapshot.
    publish_snapshot(state, observed_now);
}

/// Mode 2 consume-side discovery fan-out.
///
/// Sends `GetSnapshotsInfo` (code 76) to handshaken peers that
/// advertise UTXO+verify_tx in their `PeerFeature::Mode` (i.e. Mode
/// 1/2/3 peers — Mode 5/6 peers serve nothing and are skipped).
/// Each eligible peer is queried at most once per discovery epoch;
/// the reducer's `should_query` / `mark_queried` enforces this.
///
/// Returns early when:
/// * the node wasn't booted with `utxo_bootstrap = true`, or
/// * we already have applied UTXO state (`best_full_block > 0`).
///
/// The reducer suppresses discovery after selection unless an authenticated
/// manifest has no voters left and needs fresh suppliers.
fn request_snapshots_info_fan_out(state: &mut NodeState) {
    if !state.utxo_bootstrap_enabled {
        return;
    }
    if state.store.chain_state_meta().best_full_block_height > 0 {
        return;
    }
    // Collect eligible peers up front so the registry borrow ends
    // before the mutating `mark_queried` calls.
    let eligible: Vec<PeerId> = state
        .peer_manager
        .active_peers()
        .filter_map(|info| {
            let spec = info.peer_spec.as_ref()?;
            let utxo_serving = spec.features.iter().any(|f| {
                matches!(
                    f,
                    PeerFeature::Mode {
                        state_type: 0,
                        verify_tx: true,
                        ..
                    }
                )
            });
            if utxo_serving && state.snapshot_bootstrap.should_query(&info.addr) {
                Some(info.addr)
            } else {
                None
            }
        })
        .collect();

    if eligible.is_empty() {
        return;
    }

    let payload = message::serialize_get_snapshots_info();
    for peer in eligible {
        // try_send returns false when the per-peer outbound channel
        // is full; in that case we skip the mark so we'll retry the
        // peer next tick. Avoids a "marked but never delivered" leak
        // that would silently exclude the peer from the discovery
        // round.
        if send_to_peer(
            state,
            &peer,
            message::CODE_GET_SNAPSHOTS_INFO,
            payload.clone(),
        ) {
            state.snapshot_bootstrap.mark_queried(peer);
        }
    }
}

/// NiPoPoW bootstrap consume side. Four actions per tick, gated
/// by `popow_bootstrap.is_active`:
///
/// 1. Request fan-out: send `GetNipopowProof(m=6, k=10)` to each
///    active peer we haven't already asked. Scala peers respond
///    with their pre-computed proof anchored at
///    `snapshot_height - LastHeadersInContext`
///    (`HeadersProcessor.scala:179`).
/// 2. Apply on quorum: once the reducer transitions to
///    `BestSelected` (after at least `quorum` valid proofs have
///    been latched), hand the best proof to
///    `StateStore::apply_popow_proof`. On success, mark the
///    reducer terminal.
/// 3. After apply, the existing header_proc pipeline picks up
///    the bounded forward catchup from `best_header_height + 1`
///    naturally — no separate code path needed.
/// 4. Without a quorum long after the first request, and with proofs that
///    could not be used, abandon the bootstrap, which starts ordinary
///    header sync (`PopowBootstrap::fallback_due`).
///
/// No-op when `nipopow_bootstrap` is disabled or when the reducer
/// has reached terminal state.
fn drive_popow_bootstrap(state: &mut NodeState, now: Instant) {
    use ergo_p2p::message;
    use ergo_validation::popow::NipopowVerificationResult;

    // Activity gate: the reducer stays active while the store is
    // still in Dense mode (no proof applied yet). The store's
    // fresh-only precondition rejects a Dense store whose header tip
    // is nonzero; that refusal is handled below without changing the
    // existing header tables.
    let store_is_dense = matches!(
        state.store.chain_state_meta().header_availability,
        ergo_state::chain::HeaderAvailability::Dense
    );
    let Some(popow) = state.popow_bootstrap.as_mut() else {
        return;
    };
    if !store_is_dense || popow.is_terminal() {
        return;
    }

    // Apply phase first: if quorum reached, run the apply path. We
    // do this BEFORE the request phase so a node that just hit
    // quorum doesn't waste a tick fan-out before applying.
    if popow.quorum_reached() {
        // Clone the best proof out so we can release the &mut popow
        // borrow before calling state.store.apply_popow_proof (which
        // also takes &mut self via the store).
        let proof_opt = popow.best_proof().cloned();
        if let Some(proof) = proof_opt {
            // Header-level checkpoint (Scala `hdrCheckpoint`), defence in
            // depth. Proofs are already checked at ingress
            // (`messaging::popow`) so a violating proof never reaches the
            // verifier; this second check covers any future path that latches
            // a best proof without going through that handler.
            //
            // Rejection is NOT terminal: dropping only the latched proof and
            // returning to `Requesting` keeps the honest quorum count and lets
            // other providers finish the bootstrap. Marking the reducer
            // `Applied` here would let one bad proof disable NiPoPoW for the
            // whole run while reporting a bootstrap that never happened.
            let checkpoint = state.executor.header_checkpoint();
            if let Err(e) =
                ergo_sync::popow_bootstrap::check_proof_against_checkpoint(&proof, checkpoint)
            {
                let culprit = state
                    .popow_bootstrap
                    .as_mut()
                    .and_then(|popow| popow.reject_best_proof());
                warn!(
                    error = %e,
                    peer = ?culprit,
                    "NiPoPoW: best proof violates the configured header checkpoint; \
                     proof dropped, bootstrap continues",
                );
                if let Some(peer) = culprit {
                    flush_actions(
                        state,
                        vec![ergo_sync::coordinator::Action::Penalize {
                            peer,
                            penalty: ergo_p2p::peer::Penalty::Misbehavior,
                        }],
                    );
                }
                return;
            }
            match state
                .store
                .as_utxo_mut()
                .expect("utxo-only: NiPoPoW proof apply is gated off in digest mode")
                .apply_popow_proof(&proof)
            {
                Ok(()) => {
                    info!(
                        suffix_height = proof.suffix_head.header.height,
                        tail_len = proof.suffix_tail.len(),
                        "NiPoPoW: applied verified proof to history",
                    );
                    // Mode 3 — mirror the proof-time prune
                    // sentinel into SyncState so the coordinator's
                    // request-side gate denies sub-sentinel sections
                    // from the first post-proof tick. Symmetric with
                    // the install_snapshot_state branch above.
                    if let Ok(sentinel) = state.store.read_minimal_full_block_height() {
                        if sentinel > 1 {
                            state
                                .coordinator
                                .sync_state_mut()
                                .set_prune_sentinel(sentinel);
                        }
                    }
                    refresh_api_identity(state);
                    if let Some(popow) = state.popow_bootstrap.as_mut() {
                        popow.mark_applied();
                    }
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        "NiPoPoW: proof application refused; bootstrap abandoned",
                    );
                    // Terminal failure releases outbound header sync without
                    // reporting a proof that never committed as applied.
                    if let Some(popow) = state.popow_bootstrap.as_mut() {
                        popow.mark_abandoned(e.to_string());
                    }
                }
            }
        }
        return;
    }

    if let Some(reason) = popow.fallback_due(now) {
        warn!(
            reason = %reason,
            "NiPoPoW: giving up on proofs; syncing all headers from genesis instead",
        );
        popow.mark_abandoned(reason);
        return;
    }

    // Request phase: fan out to peers that pass the NipopowSupport
    // filter (Scala parity:
    // VersionBasedPeerFilteringRule.NipopowSupportFilter at
    // VersionBasedPeerFilteringRule.scala:79-91). Excludes peers
    // that are themselves NiPoPoW-bootstrapped (they have no
    // extension/interlinks data to prove from) and peers below the
    // Version::NIPOPOW threshold.
    let eligible: Vec<_> = state.peer_manager.popow_capable_peers(now);
    let pending = popow.pending_request_peers(&eligible);
    if pending.is_empty() {
        return;
    }
    // header_id_opt = None lets Scala serve its pre-computed
    // anchored proof (HeadersProcessor.scala:179 takes the proof
    // at snapshot_height - LastHeadersInContext).
    let payload = message::serialize_get_nipopow_proof(&ergo_p2p::types::NipopowProofData {
        m: ergo_p2p::types::P2P_NIPOPOW_PROOF_M,
        k: ergo_p2p::types::P2P_NIPOPOW_PROOF_K,
        header_id_opt: None,
    });
    for peer in pending {
        if send_to_peer(
            state,
            &peer,
            message::CODE_GET_NIPOPOW_PROOF,
            payload.clone(),
        ) {
            if let Some(popow) = state.popow_bootstrap.as_mut() {
                popow.mark_requested(peer, now);
            }
        }
    }
    // Silence the unused warning when only the apply path was hit
    // above; the borrow-checker forced us to scope reads of `popow`
    // tightly around state.store mutations.
    let _ = NipopowVerificationResult::ValidationError;
}

/// Mode 2 consume-side: drive the post-Selected manifest-download
/// state machine. Three actions, in this fixed order:
///
/// 1. Evict the pending voter if they've stayed silent longer than
///    [`ergo_sync::snapshot_bootstrap::MANIFEST_REQUEST_TIMEOUT`].
///    This unblocks rotation when the chosen peer is slow or
///    censoring.
/// 2. Park if the header chain hasn't reached the snapshot height
///    yet — the trust check needs the canonical state_root at
///    that height, which isn't available until headers catch up.
/// 3. Send `GetManifest` to a quorum voter and mark the request
///    pending. Strict ownership: only that peer's reply will be
///    accepted (enforced by the reducer).
fn drive_manifest_request(state: &mut NodeState, now: Instant) {
    if !state.utxo_bootstrap_enabled {
        return;
    }
    if state.store.chain_state_meta().best_full_block_height > 0 {
        return;
    }

    state.snapshot_bootstrap.check_request_timeout(now);

    prune_conflicting_snapshot_votes(state);

    let Some((peer, height, manifest_id)) = state.snapshot_bootstrap.should_request_manifest()
    else {
        return;
    };

    // Park while headers lag. The trust check requires the
    // canonical header at `height`; until best-header catches up
    // we can't verify, so we don't request. Each sync_tick re-checks.
    let best_header = state.store.chain_state_meta().best_header_height as i32;
    if best_header < height {
        return;
    }

    let payload = message::serialize_get_manifest(&manifest_id);
    if send_to_peer(state, &peer, message::CODE_GET_MANIFEST, payload) {
        state
            .snapshot_bootstrap
            .mark_manifest_requested(peer, height, manifest_id, now);
    }
}

/// Mode 2 consume-side: drive the chunk-download phase. Runs at
/// the top of every sync_tick once the manifest has been verified.
///
/// Step 1 — lazy init: when state is `ManifestVerified` and no
///   `ChunkAssembly` exists yet, take the verified manifest bytes,
///   enumerate expected chunk IDs, create the assembly, stash the
///   bytes in `state.pending_manifest_bytes` for the eventual
///   reconstruction.
/// Step 2 — drive: track supplier silence, release timed-out slots
///   and rotate chunk requests across eligible suppliers.
/// Step 3 — complete: when every chunk has arrived, take chunks +
///   manifest bytes and run `reconstruct_tree`. Stash the result
///   in `state.reconstructed_tree` for 2i.
fn drive_chunk_download(state: &mut NodeState, now: Instant) {
    drive_chunk_requests(state, now);
    // Chunks can exceed the general frame limit; let them in only while some
    // are outstanding.
    state.event_byte_budget.accept_large_chunks(
        state
            .chunk_assembly
            .as_ref()
            .is_some_and(|ca| ca.is_downloading()),
    );
}

/// An authenticated manifest fixes the target before any hints are used.
/// Keep voters and archive fallback, and also admit an eligible suffix
/// peer that reports serving this height. The preferred prefix excludes
/// known gaps unless every supplier reports a gap.
fn chunk_suppliers(state: &NodeState, now: Instant) -> (Vec<PeerId>, usize, bool) {
    let mut pool = state.snapshot_bootstrap.voters_for_selected_manifest();
    let voters = pool.len();
    let mut known: std::collections::HashSet<_> = pool.iter().copied().collect();
    let allowed = |p: &PeerId| !state.snapshot_bootstrap.supplier_excluded(p);
    for peer in state.peer_manager.block_section_capable_peers(now) {
        if allowed(&peer) && known.insert(peer) {
            pool.push(peer);
        }
    }
    let BootstrapState::ManifestVerified { height, .. } = state.snapshot_bootstrap.state() else {
        let len = pool.len();
        return (pool, len, voters > 0);
    };
    let coverage = |peer: &PeerId| {
        state
            .registry
            .peers
            .get(peer)
            .and_then(|r| r.extensions.snapshot_coverage(height as u32))
    };
    for peer in state.peer_manager.eligible_download_peers(now) {
        if coverage(&peer) == Some(true) && allowed(&peer) && known.insert(peer) {
            pool.push(peer);
        }
    }
    // Only voters and peers claiming this snapshot advance the silence
    // clock. An archive fallback alone may never have held the snapshot.
    let has_supplier = voters > 0 || pool.iter().any(|p| coverage(p) == Some(true));
    // Stable sorting leaves voters first among otherwise equal candidates.
    pool[voters..].sort_by_key(|p| coverage(p) != Some(true));
    pool.sort_by_key(|p| coverage(p) == Some(false));
    let preferred = pool.partition_point(|p| coverage(p) != Some(false));
    let preferred = if preferred == 0 {
        pool.len()
    } else {
        preferred
    };
    (pool, preferred, has_supplier)
}

fn drive_chunk_requests(state: &mut NodeState, now: Instant) {
    if !state.utxo_bootstrap_enabled {
        return;
    }
    if state.store.chain_state_meta().best_full_block_height > 0 {
        return;
    }

    // Step 1: lazy init.
    if state.chunk_assembly.is_none() {
        let BootstrapState::ManifestVerified { .. } = state.snapshot_bootstrap.state() else {
            return;
        };
        let Some(bytes) = state.snapshot_bootstrap.take_verified_manifest_bytes() else {
            halt_snapshot_bootstrap(
                state,
                &"verified manifest bytes missing during assembly initialization",
            );
            return;
        };
        let expected_ids =
            match ergo_state::avl::snapshot_codec::enumerate_expected_chunk_ids(&bytes) {
                Ok(ids) => ids,
                Err(e) => {
                    halt_snapshot_bootstrap(state, &e);
                    return;
                }
            };
        info!(
            count = expected_ids.len(),
            "Mode 2: initialized chunk assembly from verified manifest",
        );
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(
            expected_ids,
        ));
        state.pending_manifest_bytes = Some(bytes);
    }

    if state.reconstructed_tree.is_none() && state.pending_manifest_bytes.is_none() {
        halt_snapshot_bootstrap(state, &"chunk assembly is missing its manifest handoff");
        return;
    }

    let (pool, preferred, has_supplier) = chunk_suppliers(state, now);
    let Some(ca) = state.chunk_assembly.as_mut() else {
        return;
    };
    ca.count_silence(now, has_supplier);
    if ca.is_stalled() {
        warn!("Mode 2: no peer sends the chunks of this snapshot; looking for another one");
        state.chunk_assembly = None;
        state.pending_manifest_bytes = None;
        state.snapshot_bootstrap.rest_current_manifest(now);
        return;
    }

    // Step 2: drive the assembly.
    let stale = ca.take_timed_out_requests(now);
    if !stale.is_empty() {
        info!(
            count = stale.len(),
            "Mode 2: chunk-request slots timed out, re-queued",
        );
    }
    let to_request = ca.next_to_request();

    if !to_request.is_empty() {
        if pool.is_empty() {
            return;
        }
        let mut sent = 0usize;
        for (i, subtree_id) in to_request.iter().enumerate() {
            // A failed claim must not monopolize the final chunk. On a
            // timeout, move past the previous owner even if this requires
            // falling back to a peer with an old negative hint.
            let last = stale
                .iter()
                .find(|(id, _)| id == subtree_id)
                .and_then(|(_, peer)| pool.iter().position(|p| p == peer));
            let peer = match last {
                Some(index) if preferred > 1 => pool[(index + 1) % preferred],
                Some(index) => pool[(index + 1) % pool.len()],
                None => pool[i % preferred],
            };
            let payload = message::serialize_get_utxo_chunk(subtree_id.as_bytes());
            if send_to_peer(state, &peer, message::CODE_GET_UTXO_CHUNK, payload) {
                super::messaging::note_chunk_asked(state, peer);
                if let Some(ca) = state.chunk_assembly.as_mut() {
                    ca.mark_requested(*subtree_id, peer, now);
                }
                sent += 1;
            }
        }
        if sent > 0 || !to_request.is_empty() {
            if let Some(ca) = state.chunk_assembly.as_ref() {
                info!(
                    sent,
                    requested = to_request.len(),
                    pool_size = pool.len(),
                    received = ca.received_count(),
                    total = ca.total_count(),
                    "Mode 2: chunk batch dispatched",
                );
            }
        }
    }

    // Step 3: reconstruct when complete.
    let ready_to_reconstruct = state
        .chunk_assembly
        .as_ref()
        .is_some_and(|ca| ca.is_complete())
        && state.reconstructed_tree.is_none()
        && state.pending_manifest_bytes.is_some();
    if ready_to_reconstruct {
        // This takes a while; say so first.
        publish_snapshot(state, now);
        let chunks = state
            .chunk_assembly
            .as_mut()
            .and_then(|ca| ca.take_chunks());
        let manifest_bytes = state.pending_manifest_bytes.take();
        match (chunks, manifest_bytes) {
            (Some(chunks), Some(bytes)) => {
                let result = {
                    let phase = state.executor.apply_phase_metrics();
                    let _apply = phase.begin();
                    ergo_state::avl::snapshot_codec::reconstruct_tree(&bytes, &chunks)
                };
                match result {
                    Ok(tree) => {
                        info!(
                            root_label = %hex::encode(tree.root_label.as_bytes()),
                            tree_height = tree.tree_height,
                            node_count = tree.nodes.len(),
                            "Mode 2: UTXO tree reconstructed from snapshot",
                        );
                        state.reconstructed_tree = Some(tree);
                    }
                    Err(e) => {
                        handle_snapshot_reconstruction_error(state, e);
                    }
                }
            }
            _ => {
                halt_snapshot_bootstrap(
                    state,
                    &"assembly complete but missing chunks or manifest bytes",
                );
            }
        }
    }
}

/// Resolution of the canonical header id at a snapshot anchor
/// height, for the Mode 2 / Mode 4 install re-fetch and the
/// manifest-verification trust check.
///
/// The arms are NOT interchangeable, and in particular a
/// [`ergo_state::chain::HeightLookup::SparseGap`] splits into two
/// operationally opposite outcomes on a NiPoPoW-bootstrapped store:
///
/// * `Defer` — the anchor is inside the proof's dense range
///   `[dense_from_height, best_header_height]` but the index row has
///   not landed yet. Retry; the row materializes on its own.
/// * `UnreachableGap` — the anchor is BELOW `dense_from_height`, in
///   the proof's sparse prefix. Bounded forward catch-up starts at
///   `best_header_height + 1` and `rewrite_best_chain_into_index`
///   (`ergo-state/src/store/height_index.rs:204`) stops its backward
///   walk at the first height whose row already matches, so nothing
///   ever back-fills `HEADER_CHAIN_INDEX` below `dense_from_height`.
///   Treating this as `Defer` retries forever while logging "catchup
///   pending", so the bootstrap silently never completes. It is
///   terminal for THIS manifest/anchor: the discovered snapshot
///   epoch predates the NiPoPoW proof this node bootstrapped from,
///   and that specific (height, manifest_id) pair can never be
///   installed. Both call sites self-heal rather than halt the
///   node — `messaging/manifest.rs` evicts the voter and lets
///   discovery reselect; `install_reconstructed_snapshot` additionally
///   drops the already-verified manifest and any in-flight chunk
///   assembly for it before falling back to discovery, since the
///   race that produces `UnreachableGap` at install time (the proof
///   landing after this manifest already verified) means the bytes
///   in hand are for a manifest that can never be installed either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallAnchor {
    /// `HEADER_CHAIN_INDEX[height]` is populated — install may run.
    Ready([u8; 32]),
    /// Index row absent but reachable: retry on the next tick.
    Defer,
    /// Index row absent and unreachable — the anchor sits in the
    /// NiPoPoW sparse prefix, which forward catch-up never fills.
    UnreachableGap { dense_from_height: u32 },
    /// The anchor is above `best_header_height`. Header sync cannot
    /// reach it from here; the operator must intervene.
    AboveTip,
}

/// Re-check held snapshot votes against the header chain as it grows. Votes
/// taken while headers were still syncing may later turn out to name a state
/// root the chain contradicts, or a height above the synced header tip; those
/// are dropped so they can neither win the selection nor park the manifest
/// driver (which waits for headers to reach the selected height).
pub(crate) fn prune_conflicting_snapshot_votes(state: &mut NodeState) {
    for vote in state.snapshot_bootstrap.distinct_votes() {
        if snapshot_vote_conflicts(state, vote.0, &vote.1) {
            let removed = state.snapshot_bootstrap.drop_votes_for(vote);
            if removed > 0 {
                warn!(
                    height = vote.0,
                    manifest_id = %hex::encode(vote.1),
                    removed,
                    "dropping snapshot votes that contradict the header chain",
                );
            }
        }
    }
}

/// Whether a `SnapshotsInfo` entry `(height, manifest_id)` contradicts our
/// header chain: a height at which no snapshot is taken, a best-chain header at
/// that height whose state root does not start with `manifest_id`, a height in the
/// unreachable NiPoPoW prefix, or a height above the best header once the
/// header chain is synced. Entries the chain cannot judge yet (headers
/// still syncing, or a store error) do not conflict.
pub(crate) fn snapshot_vote_conflicts(
    state: &NodeState,
    height: i32,
    manifest_id: &[u8; 32],
) -> bool {
    if height <= 0 {
        return true;
    }
    // Private networks can take snapshots at other heights.
    if PUBLIC_NETWORK_MAGICS.contains(&state.magic) && !ends_snapshot_epoch(height as u32) {
        return true;
    }
    let Some(store) = state.store.as_utxo() else {
        return false;
    };
    match resolve_install_anchor(store, height as u32) {
        Ok(InstallAnchor::Ready(header_id)) => {
            let Ok(Some(bytes)) = ergo_state::HeaderSectionStore::get_header(store, &header_id)
            else {
                return false;
            };
            match ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(
                &bytes,
            )) {
                Ok(header) => header.state_root.as_bytes()[..32] != manifest_id[..],
                Err(_) => false,
            }
        }
        Ok(InstallAnchor::UnreachableGap { .. }) => true,
        Ok(InstallAnchor::AboveTip) => state.coordinator.sync_state().headers_chain_synced(),
        Ok(InstallAnchor::Defer) | Err(_) => false,
    }
}

/// Classify the snapshot anchor height against the store's
/// sparse-aware height lookup. Split out of
/// [`install_reconstructed_snapshot`] so the composed Mode 4
/// handoff — a `SparseGap` deferral resolving to `Dense` once
/// bounded forward catch-up indexes the height, versus the
/// permanently-unreachable sparse-prefix anchor — is directly
/// testable without standing up a full `NodeState`.
pub(crate) fn resolve_install_anchor(
    store: &ergo_state::store::StateStore,
    snapshot_height: u32,
) -> Result<InstallAnchor, ergo_state::store::StateError> {
    use ergo_state::chain::{HeaderAvailability, HeightLookup};
    Ok(match store.lookup_header_at_height(snapshot_height)? {
        HeightLookup::Dense(id) => InstallAnchor::Ready(id),
        HeightLookup::SparseGap => {
            match store.chain_state().header_availability {
                HeaderAvailability::PoPowSparse {
                    dense_from_height, ..
                } if snapshot_height < dense_from_height => {
                    InstallAnchor::UnreachableGap { dense_from_height }
                }
                // Dense-mode gaps and in-dense-range gaps are the
                // corruption / not-yet-indexed shapes the store
                // already logs; retrying is the safe response.
                _ => InstallAnchor::Defer,
            }
        }
        HeightLookup::AboveTip => InstallAnchor::AboveTip,
    })
}

/// Retain the one-shot reconstruction while header catchup or a checkpoint
/// anchor is still pending. Recovery and local failures discard it instead.
fn defer_reconstructed_tree(
    state: &mut NodeState,
    reconstructed: ergo_state::avl::snapshot_codec::ReconstructedTree,
) {
    state.reconstructed_tree = Some(reconstructed);
}

/// Discard an unusable epoch, such as an unreachable or reorged anchor.
/// Supplier-only failures must preserve the authenticated epoch instead.
pub(super) fn recover_snapshot_bootstrap(
    state: &mut NodeState,
    culprit: Option<PeerId>,
) -> Vec<ergo_sync::coordinator::Action> {
    state.chunk_assembly = None;
    state.pending_manifest_bytes = None;
    state.reconstructed_tree = None;
    state.snapshot_bootstrap.reject_current_manifest(culprit);
    culprit
        .into_iter()
        .map(|peer| ergo_sync::coordinator::Action::Penalize {
            peer,
            penalty: ergo_p2p::peer::Penalty::Misbehavior,
        })
        .collect()
}

pub(super) fn halt_snapshot_bootstrap(state: &mut NodeState, reason: &dyn std::fmt::Display) {
    tracing::error!(error = %reason, "snapshot bootstrap stopped; operator intervention required");
    state.chunk_assembly = None;
    state.pending_manifest_bytes = None;
    state.reconstructed_tree = None;
    state.snapshot_bootstrap.halt();
}

/// Retry authenticated manifests with invalid metadata from another supplier;
/// reject the epoch only after three distinct servers fail. Local errors halt.
/// Chunks have already been consumed, so a replacement manifest starts a new assembly.
/// Scala `avldb/.../ProxyInternalProverNode.scala:21-22` hashes balance and child
/// labels, excluding separator keys; root authentication cannot verify separators.
fn handle_snapshot_reconstruction_error(
    state: &mut NodeState,
    error: ergo_state::store::StateError,
) {
    if matches!(
        error,
        ergo_state::store::StateError::InvalidSnapshotManifest(_)
    ) {
        let target = state.snapshot_bootstrap.state();
        let Some((peer, failures)) = state.snapshot_bootstrap.retry_verified_manifest() else {
            halt_snapshot_bootstrap(
                state,
                &"manifest reconstruction failed without a verified supplier",
            );
            return;
        };
        state.chunk_assembly = None;
        state.pending_manifest_bytes = None;
        state.reconstructed_tree = None;
        if failures >= 3 {
            warn!(error = %error, %peer, ?target, failures,
                "Mode 2: three distinct manifest suppliers failed; rejecting snapshot epoch");
        } else {
            warn!(error = %error, %peer, ?target, failures,
                "Mode 2: invalid manifest metadata; evicting supplier and retrying the same epoch");
        }
        flush_actions(
            state,
            vec![ergo_sync::coordinator::Action::Penalize {
                peer,
                penalty: ergo_p2p::peer::Penalty::Misbehavior,
            }],
        );
    } else {
        // Manifest parsing and chunk authentication already succeeded at ingress.
        // Repeating those operations or splicing arenas cannot implicate a new peer.
        halt_snapshot_bootstrap(state, &error);
    }
}

/// Mode 2 consume-side: install the reconstructed UTXO snapshot
/// into the running `StateStore`. Final step of bootstrap.
///
/// Re-fetches the canonical header before installation. Unreachable epochs
/// return to discovery and are excluded for the rest of this session. Local
/// errors (including store refusal, I/O and broken invariants) stop bootstrap
/// with an ERROR and leave peer votes untouched. Authenticated data that no
/// longer matches the canonical root is a reorg, so its epoch is abandoned
/// without penalizing the supplier.
///
/// Reachable header gaps and pending checkpoint anchors retain the reconstructed
/// tree for a later tick. Reconstruction consumes the manifest and chunks once;
/// deferral must retain the tree, while recovery and halt clear the entire handoff.
/// On success, the store atomically installs the tree and snapshot chain position,
/// then normal block sync resumes at `snapshot_height + 1`.
fn install_reconstructed_snapshot(state: &mut NodeState) {
    let Some(reconstructed) = state.reconstructed_tree.take() else {
        return;
    };
    // Pull snapshot_height from the bootstrap state.
    let (snapshot_height, manifest_id) = match state.snapshot_bootstrap.state() {
        BootstrapState::ManifestVerified {
            height,
            manifest_id,
        } => (height, manifest_id),
        other => {
            warn!(
                state = ?other,
                "Mode 2: install called without ManifestVerified — bootstrap halted",
            );
            halt_snapshot_bootstrap(state, &"install called without ManifestVerified");
            return;
        }
    };

    // Sanity: reconstructed.root_label must equal manifest_id (both
    // come from authenticated sources; failure here is a code bug).
    if reconstructed.root_label.as_bytes() != &manifest_id {
        warn!(
            reconstructed = %hex::encode(reconstructed.root_label.as_bytes()),
            manifest_id = %hex::encode(manifest_id),
            "Mode 2: reconstructed root mismatches manifest_id",
        );
        halt_snapshot_bootstrap(
            state,
            &"reconstructed root mismatches authenticated manifest",
        );
        return;
    }

    // Re-fetch the canonical header at snapshot_height. A reorg
    // since the earlier trust check can change the committed state root.
    let header_id = match resolve_install_anchor(
        state
            .store
            .as_utxo()
            .expect("utxo-only: Mode 2 snapshot install is gated off in digest mode"),
        snapshot_height as u32,
    ) {
        Ok(InstallAnchor::Ready(id)) => id,
        Ok(InstallAnchor::Defer) => {
            tracing::debug!(
                height = snapshot_height,
                "Mode 2: install — SparseGap at snapshot height; deferring (catchup pending)",
            );
            return defer_reconstructed_tree(state, reconstructed);
        }
        Ok(InstallAnchor::UnreachableGap { dense_from_height }) => {
            // A proof can arrive after manifest verification. This epoch is
            // now unreachable, so exclude it without blaming its honest server.
            warn!(
                height = snapshot_height,
                dense_from_height,
                "Mode 4: install — snapshot anchor is below the NiPoPoW proof's \
                 dense_from_height, so forward catchup can never index it. The \
                 verified manifest is unreachable from this proof; dropping it \
                 and returning to manifest discovery for a reachable epoch.",
            );
            let actions = recover_snapshot_bootstrap(state, None);
            flush_actions(state, actions);
            return;
        }
        Ok(InstallAnchor::AboveTip) => {
            warn!(
                height = snapshot_height,
                "Mode 2: install — snapshot height above best_header_height; halted",
            );
            halt_snapshot_bootstrap(state, &"snapshot height above best header tip");
            return;
        }
        Err(e) => {
            halt_snapshot_bootstrap(state, &e);
            return;
        }
    };
    let header_bytes = match state.store.get_header(&header_id) {
        Ok(Some(b)) => b,
        Ok(None) => {
            halt_snapshot_bootstrap(state, &"snapshot header bytes missing");
            return;
        }
        Err(e) => {
            halt_snapshot_bootstrap(state, &e);
            return;
        }
    };
    let header = match read_header(&mut VlqReader::new(&header_bytes)) {
        Ok(h) => h,
        Err(e) => {
            halt_snapshot_bootstrap(state, &e);
            return;
        }
    };

    if ergo_sync::snapshot_bootstrap::verify_manifest_against_state_root(
        &manifest_id,
        reconstructed.tree_height,
        &header.state_root,
    )
    .is_err()
    {
        warn!(
            height = snapshot_height,
            "snapshot canonical state root changed; abandoning epoch"
        );
        let actions = recover_snapshot_bootstrap(state, None);
        flush_actions(state, actions);
        return;
    }

    let snapshot_height_u32 = snapshot_height as u32;

    // Header-checkpoint anchor (Scala `ergo.node.checkpoint`). A Mode 2
    // install adopts state the node never computed; the manifest is bound to
    // the header chain's `state_root`, and the header chain in turn is bound
    // to the operator's anchor. Refuse to install state at or above an anchor
    // this node has not actually passed. See the trust argument in
    // `ergo_sync::snapshot_bootstrap::manifest`.
    if let Some(ckpt) = state.executor.header_checkpoint() {
        let observed = match state
            .store
            .as_utxo()
            .expect("utxo-only: Mode 2 snapshot install is gated off in digest mode")
            .lookup_header_at_height(ckpt.height)
        {
            Ok(ergo_state::chain::HeightLookup::Dense(id)) => Some(id),
            Ok(ergo_state::chain::HeightLookup::SparseGap)
            | Ok(ergo_state::chain::HeightLookup::AboveTip) => None,
            Err(e) => {
                halt_snapshot_bootstrap(state, &e);
                return;
            }
        };
        if let Err(e) = ergo_sync::snapshot_bootstrap::snapshot_install_anchor_check(
            snapshot_height_u32,
            Some(ckpt),
            observed,
        ) {
            // Standing condition, re-evaluated every tick: warn once, then
            // keep it at debug so a refused install is visible without
            // flooding the log.
            if state.snapshot_anchor_refusal_warned {
                tracing::debug!(
                    error = %e,
                    snapshot_height = snapshot_height_u32,
                    "Mode 2: install still refused by the header checkpoint anchor",
                );
            } else {
                state.snapshot_anchor_refusal_warned = true;
                warn!(
                    error = %e,
                    snapshot_height = snapshot_height_u32,
                    checkpoint_height = ckpt.height,
                    "Mode 2: install refused — the configured header checkpoint has not \
                     been passed on this node's header chain; no snapshot will be \
                     installed until it is (clear [chain] checkpoint to install unanchored)",
                );
            }
            // Not a halt: the anchor may still become observed (bounded
            // catchup filling in the header chain). Put the reconstructed
            // tree back so the next tick's `take()` finds it again — the
            // tree can't be rebuilt otherwise, since `pending_manifest_bytes`
            // is already consumed by this point.
            return defer_reconstructed_tree(state, reconstructed);
        }
    }

    let phase = state.executor.apply_phase_metrics();
    let _apply = phase.begin();
    match state
        .store
        .as_utxo_mut()
        .expect("utxo-only: Mode 2 snapshot install is gated off in digest mode")
        .install_snapshot_state(
            reconstructed,
            snapshot_height_u32,
            header_id,
            &header.state_root,
        ) {
        Ok(()) => {
            info!(
                snapshot_height = snapshot_height,
                header_id = %hex::encode(header_id),
                manifest_id = %hex::encode(manifest_id),
                "Mode 2: bootstrap complete — UTXO state installed; \
                 normal block sync resumes from snapshot_height + 1",
            );
            // Latch the install-time facts before the reducer clears its own
            // copy — see `NodeState::installed_snapshot`'s doc comment.
            state.installed_snapshot = Some((snapshot_height_u32, manifest_id));
            // Align the coordinator's SyncState with the store's new
            // best_full_block_height. WITHOUT this, the coordinator
            // keeps its SyncState.best_full_block_height = 0 (from
            // boot), and `blocks_to_download()` filters the pending
            // queue by `best_full_block_height + download_window` =
            // [0, 384]. Recovery seeds pending blocks at heights
            // ~1.78M (snapshot+1 onwards), which all fall OUTSIDE
            // that stale window → empty request batch every tick →
            // post-install stall.
            //
            // Scala doesn't have this split-brain because
            // `nextModifiersToDownload` reads `bestFullBlockOpt` from
            // the history reader each call rather than a coordinator-
            // side cached copy
            // (ToDownloadProcessor.scala:82-103). Our cached
            // SyncState needs explicit sync after install.
            state
                .coordinator
                .sync_state_mut()
                .set_best_full_block(snapshot_height_u32);
            // Mode 3 — mirror the install-time prune
            // sentinel into SyncState so the coordinator's
            // request-side gate denies sub-sentinel sections from
            // the first post-install tick rather than waiting for
            // the first post-install block apply. Without this,
            // there is a window where the request gate misclassifies
            // and the executor/storage gates have to catch the
            // resulting sections.
            if let Ok(sentinel) = state.store.read_minimal_full_block_height() {
                if sentinel > 1 {
                    state
                        .coordinator
                        .sync_state_mut()
                        .set_prune_sentinel(sentinel);
                }
            }
            refresh_api_identity(state);
            // Release the section-suppression gate so the normal
            // block-section pipeline can take over from
            // `snapshot_height + 1`. Without this the coordinator
            // would keep dropping section requests + payloads even
            // though the bootstrap is over.
            state.coordinator.set_bootstrap_in_progress(false);
            // Reset the recovery latch so the next sync_tick
            // re-runs `recover_coordinator` against the new
            // `best_full_block_height`. Without this, the
            // coordinator's pending-block queue stays empty for
            // the post-snapshot window `[snapshot_height+1,
            // best_header_height]` and the executor never requests
            // sections — Mode 2 part 2L fix found during live-test
            // of the 2k path.
            state.executor.reset_recovery_done();
        }
        Err(e) => {
            halt_snapshot_bootstrap(state, &e);
        }
    }
}

/// Mode 2 serve-side: when the tip is at a snapshot height, start to write the
/// state after that block into a file. Blocks go on meanwhile, see
/// [`super::snapshot_state`].
///
/// A tick that applies the block at that height and the next one leaves this
/// node without a snapshot until the next such height.
fn maybe_rebuild_serve_snapshot(state: &mut NodeState) {
    // UTXO-only: the digest backend has no box tree to build a manifest from.
    // Gate on the backend KIND, not the `state_type` config — covered by
    // `mode_5_survives_a_sync_tick`.
    let Some(store) = state.store.as_utxo_mut() else {
        return;
    };
    state
        .snapshot_state
        .poll(|id| snapshot_is_on_chain(store, id));
    let chain = store.chain_state_meta();
    let tip = chain.best_full_block_height;
    if is_snapshot_height(tip, chain.best_header_height) {
        start_snapshot(store, &mut state.snapshot_state);
    }
}

/// Start to write the state of the tip into a file, unless that was tried.
fn start_snapshot(
    store: &mut ergo_state::store::StateStore,
    snapshots: &mut super::snapshot_state::SnapshotState,
) {
    let tip = store.height();
    let mut root = [0; 32];
    root.copy_from_slice(&store.root_digest().as_bytes()[..32]);
    if snapshots.knows((tip, root)) {
        return;
    }
    // The transaction the file is written from has to hold exactly this block.
    let snapshot = store
        .flush_persist_pipeline()
        .and_then(|()| store.committed_snapshot());
    match snapshot {
        Ok(Some(snapshot)) if snapshot.height_and_root() == (tip, root) => {
            snapshots.start(snapshot);
        }
        Ok(_) => warn!(
            height = tip,
            "no state snapshot: the stored state is of another block"
        ),
        Err(error) => warn!(height = tip, %error, "no state snapshot"),
    }
}

/// Whether the state after the applied block at this height has this root.
pub(super) fn snapshot_is_on_chain(
    store: &ergo_state::store::StateStore,
    (height, root): (u32, [u8; 32]),
) -> bool {
    let state_root = || -> Option<ergo_primitives::digest::ADDigest> {
        let reader = store.reader_handle();
        let id = reader.get_applied_header_id_at_height(height).ok()??;
        let bytes = reader.get_header(&id).ok()??;
        let mut reader = ergo_primitives::reader::VlqReader::new(&bytes);
        Some(ergo_ser::header::read_header(&mut reader).ok()?.state_root)
    };
    state_root().is_some_and(|found| found.as_bytes()[..32] == root)
}

/// Snapshot cadence. Mainnet takes a snapshot every 52,224 blocks, on the
/// last block of each epoch (`height % 52224 == 52223`): the snapshot is the
/// UTXO set after that block, and its manifest id is the root hash in that
/// block's header. Peers requesting `SnapshotsInfo` get the snapshot at one of
/// these heights; other heights aren't served because no other peer would
/// match them against its headers.
const SNAPSHOT_EVERY: u32 = 52_224;

/// The networks with [`SNAPSHOT_EVERY`] fixed: mainnet and testnet.
const PUBLIC_NETWORK_MAGICS: [[u8; 4]; 2] = [
    ergo_chain_spec::NetworkParams::MAINNET.magic,
    ergo_chain_spec::NetworkParams::TESTNET.magic,
];

/// Whether `height` is the last block of a snapshot epoch.
fn ends_snapshot_epoch(height: u32) -> bool {
    height % SNAPSHOT_EVERY == SNAPSHOT_EVERY - 1
}

/// Headers above the applied blocks from which on the node counts as syncing.
const SNAPSHOT_SYNC_GAP: u32 = 10;

/// Whether a snapshot is taken after the block at `height`: the last block of
/// a snapshot epoch, unless the node is still syncing.
fn is_snapshot_height(height: u32, best_header_height: u32) -> bool {
    ends_snapshot_epoch(height) && best_header_height.saturating_sub(height) < SNAPSHOT_SYNC_GAP
}

/// Rebuild `/api/v1/node/info` from current store state and
/// publish into the lock-free slot the API bridge reads. Called
/// after each bootstrap transition that changes the prune
/// sentinel or bootstrap provenance. Errors are logged at
/// `warn` level so a stale identity is operator-visible rather
/// than silent.
fn refresh_api_identity(state: &mut NodeState) {
    if let Err(e) = crate::node::identity::rebuild_and_publish_identity(
        state
            .store
            .as_utxo()
            .expect("utxo-only: identity rebuild seam is gated off in digest mode"),
        &state.identity_inputs,
        &state.identity_slot,
    ) {
        warn!(
            error = %e,
            "Mode 3: failed to refresh /api/v1/node/info after bootstrap transition; \
             API may report stale state until the next successful refresh",
        );
    }
}

/// Emit one structured subsystem-gauge line per [`GAUGE_INTERVAL`].
///
/// Every counter here is a known memory lever or leak indicator (issue
/// #257): delivery-tracker maps, orphan buffer, peer/ban/address-book
/// containers, mempool depth. Static cadence anchor: the action loop is the
/// single caller, so a process-wide millisecond anchor is sufficient and
/// avoids growing `NodeState`'s constructor surface again.
fn maybe_emit_gauges(state: &mut NodeState, now: Instant) {
    static LAST_GAUGE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = BASE.get_or_init(Instant::now);
    let rel_ms = now.duration_since(*base).as_millis() as u64;
    let last = LAST_GAUGE_MS.load(std::sync::atomic::Ordering::Relaxed);
    if last != 0 && rel_ms.saturating_sub(last) < GAUGE_INTERVAL.as_millis() as u64 {
        return;
    }
    LAST_GAUGE_MS.store(rel_ms, std::sync::atomic::Ordering::Relaxed);

    let dg = state.coordinator.delivery_gauges();
    let (orphan_groups, orphan_headers) = state.executor.orphan_header_gauges();
    let (peers, bans, known_addrs) = state.peer_manager.gauge_counts();
    let mempool_txs = state.mempool.size();

    // RSS KiB (Linux; 0 elsewhere) — pairs the gauge line with the
    // ergo_rss_kb /metrics series for attribution.
    let rss_kb = {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|status| {
                    status.lines().find_map(|l| {
                        l.strip_prefix("VmRSS:")
                            .and_then(|rest| rest.split_whitespace().next())
                            .and_then(|v| v.parse::<u64>().ok())
                    })
                })
                .unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            0u64
        }
    };

    // Feed the incident ring's last-gauges slot so error snapshots carry
    // fresh attribution even between gauge ticks.
    crate::incidents::set_last_gauges(
        serde_json::json!({
            "dl_inflight": dg.inflight,
            "dl_late_acceptable": dg.late_acceptable,
            "dl_received": dg.received_set,
            "orphan_headers": orphan_headers,
            "peers": peers,
            "bans": bans,
            "known_addrs": known_addrs,
            "mempool_txs": mempool_txs,
            "rss_kb": rss_kb,
        })
        .to_string(),
    );

    info!(
        target: "node_gauges",
        rss_kb,
        peers, bans, known_addrs, mempool_txs,
        dl_inflight = dg.inflight,
        dl_peers_inflight = dg.peers_with_inflight,
        dl_received = dg.received_set,
        dl_late_acceptable = dg.late_acceptable,
        dl_recently_released = dg.recently_released,
        dl_unanswered = dg.unanswered,
        orphan_groups,
        orphan_headers,
        "subsystem gauges"
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn snapshots_are_taken_on_the_last_block_of_an_epoch() {
        // Mainnet makeSnapshotEvery = 52224: heights 52223, 104447, ...
        assert!(is_snapshot_height(52_223, 52_225));
        assert!(is_snapshot_height(104_447, 104_447));
        // Epoch boundaries themselves and neighbours are not snapshot heights.
        assert!(!is_snapshot_height(52_224, 52_225));
        assert!(!is_snapshot_height(52_222, 52_225));
        assert!(!is_snapshot_height(0, 0));
        // A node that is still syncing builds nothing.
        assert!(is_snapshot_height(52_223, 52_223 + 9));
        assert!(!is_snapshot_height(52_223, 52_223 + 10));
    }

    use super::{
        install_reconstructed_snapshot, is_snapshot_height, recover_snapshot_bootstrap,
        resolve_install_anchor, InstallAnchor,
    };
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::header::read_header;
    use ergo_ser::popow_proof::NipopowProof;
    use ergo_state::store::StateStore;
    use ergo_state::test_helpers::nipopow_proof_dense_from_2;
    use ergo_state::HeaderSectionStore;
    use ergo_sync::snapshot_bootstrap::BootstrapState;
    use ergo_validation::popow::algos::{build_popow_header, pack_interlinks, update_interlinks};
    use ergo_validation::popow::proof::check_popow_header_interlinks_proof;

    #[test]
    fn the_state_of_the_tip_is_written_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
        store.initialize_genesis(&[([1; 32], vec![1])]).unwrap();
        store.enable_persist_pipeline(4).unwrap();
        let load = || crate::node::snapshot_state::SnapshotState::load(dir.path(), |_| true);
        let mut snapshots = load();
        super::start_snapshot(&mut store, &mut snapshots);
        let id = store
            .committed_snapshot()
            .unwrap()
            .unwrap()
            .height_and_root();
        assert!(snapshots.knows(id));
        while snapshots.available_manifests().is_empty() {
            snapshots.poll(|found| found == id);
        }
        // Neither the next tick nor a restart at the same block does it again.
        for mut snapshots in [snapshots, load()] {
            super::start_snapshot(&mut store, &mut snapshots);
            assert!(!snapshots.is_building());
        }
    }

    #[test]
    fn a_snapshot_is_on_the_chain_if_the_applied_block_has_its_root() {
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        let id = store.get_header_id_at_height(8).unwrap().unwrap();
        let header = store.get_header(&id).unwrap().unwrap();
        let header = read_header(&mut VlqReader::new(&header)).unwrap();
        let root = header.state_root.as_bytes()[..32].try_into().unwrap();
        // Known, but not applied.
        assert!(!super::snapshot_is_on_chain(&store, (8, root)));
        let applied: redb::TableDefinition<u64, &[u8]> = redb::TableDefinition::new("chain_index");
        let write = store.db_arc().begin_write().unwrap();
        write
            .open_table(applied)
            .unwrap()
            .insert(8, id.as_slice())
            .unwrap();
        write.commit().unwrap();
        assert!(super::snapshot_is_on_chain(&store, (8, root)));
        assert!(!super::snapshot_is_on_chain(&store, (8, [7; 32])));
        assert!(!super::snapshot_is_on_chain(&store, (7, root)));
    }

    // ----- helpers -----

    /// Open a store and commit the k=4 NiPoPoW fixture proof, which
    /// leaves the chain in `PoPowSparse { dense_from_height = 2 }`
    /// over heights 1..=8: height 1 is the sparse prefix (headers
    /// present in `HEADERS_BY_HEIGHT` but NOT in
    /// `HEADER_CHAIN_INDEX`), heights 2..=8 are the dense suffix.
    /// This is exactly the shape a Mode 4 node has between the
    /// NiPoPoW apply and bounded forward catch-up.
    fn popow_sparse_store(dir: &tempfile::TempDir) -> StateStore {
        let mut store = StateStore::open(&dir.path().join("state.redb")).expect("open store");
        store.initialize_genesis(&[]).expect("init genesis");
        store
            .apply_popow_proof(&nipopow_proof_dense_from_2())
            .expect("apply popow proof");
        store
    }

    /// Sparse-prefix height for the fixture above (`< dense_from_height`).
    const SPARSE_PREFIX_HEIGHT: u32 = 1;
    /// Dense-suffix tip height for the fixture above.
    const DENSE_TIP_HEIGHT: u32 = 8;
    /// `dense_from_height` the fixture proof commits.
    const PROOF_DENSE_FROM_HEIGHT: u32 = 2;

    fn production_profile_popow_proof() -> NipopowProof {
        let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../test-vectors/mainnet/headers_1_2000.json"
        ))
        .unwrap();
        let headers: Vec<_> = rows
            .iter()
            .take(11)
            .map(|row| {
                let bytes = hex::decode(row["bytes"].as_str().unwrap()).unwrap();
                read_header(&mut VlqReader::new(&bytes)).unwrap()
            })
            .collect();
        assert_eq!(headers.len(), 11);
        for (index, header) in headers.iter().enumerate() {
            assert_eq!(header.height, index as u32 + 1);
        }

        let mut interlinks = Vec::new();
        let mut popow_headers = Vec::with_capacity(headers.len());
        for (index, header) in headers.iter().enumerate() {
            if index > 0 {
                interlinks = update_interlinks(&headers[index - 1], &interlinks).unwrap();
            }
            let extension_fields = pack_interlinks(&interlinks);
            popow_headers.push(
                build_popow_header(header.clone(), interlinks.clone(), &extension_fields).unwrap(),
            );
        }
        assert_eq!(popow_headers[0].interlinks_proof, vec![0u8; 8]);
        for popow_header in popow_headers.iter().skip(1) {
            assert!(!popow_header.interlinks.is_empty());
            assert!(check_popow_header_interlinks_proof(popow_header));
        }

        NipopowProof {
            m: ergo_p2p::types::P2P_NIPOPOW_PROOF_M as u32,
            k: ergo_p2p::types::P2P_NIPOPOW_PROOF_K as u32,
            prefix: vec![popow_headers[0].clone()],
            suffix_head: popow_headers[1].clone(),
            suffix_tail: headers[2..].to_vec(),
            continuous: true,
        }
    }

    fn fresh_popow() -> ergo_sync::popow_bootstrap::PopowBootstrap {
        ergo_sync::popow_bootstrap::PopowBootstrap::new(
            2,
            None,
            ergo_chain_spec::DifficultyParams::mainnet(),
        )
    }

    fn sync_info_count(rx: &mut crate::peer_loop::outbound::Receiver) -> usize {
        let mut count = 0;
        while let Ok(frame) = rx.try_recv() {
            if frame.code == ergo_p2p::message::CODE_SYNC_INFO {
                count += 1;
            }
        }
        count
    }

    fn reply_to_sync(
        state: &mut crate::node::NodeState,
        peer: ergo_p2p::peer::PeerId,
        now: std::time::Instant,
    ) {
        let actions = state.coordinator.on_sync_info(
            peer,
            state.registry.peers[&peer].sync_version,
            &ergo_p2p::message::SyncInfo::V1 {
                header_ids: vec![[1; 32]],
            },
            &state.store,
            now,
        );
        // Exercise the real dispatch boundary for reciprocal replies.
        super::flush_actions(state, actions);
    }

    // ----- happy path -----

    #[test]
    fn sync_tick_future_now_evicts_inactive_peer() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = "127.0.0.1:9999".parse().unwrap();
        let base = std::time::Instant::now();
        state.peer_manager.register_outbound(peer, base).unwrap();
        state.peer_manager.mark_tcp_connected(&peer);
        state
            .peer_manager
            .complete_handshake(&peer, state.our_handshake.peer_spec.clone(), None, base)
            .unwrap();
        assert_eq!(state.peer_manager.peer_count(), 1);

        super::handle_sync_tick_at(&mut state, base + ergo_p2p::peer::INACTIVE_TIMEOUT);
        assert_eq!(state.peer_manager.peer_count(), 1);

        let now = base + ergo_p2p::peer::INACTIVE_TIMEOUT + std::time::Duration::from_secs(100);
        super::handle_sync_tick_at(&mut state, now);
        assert_eq!(state.peer_manager.peer_count(), 0);
    }

    #[test]
    fn sync_info_fresh_popow_waits_until_proof_applied() {
        use ergo_p2p::peer::SyncVersion;
        use std::time::{Duration, Instant};
        for version in [SyncVersion::V1, SyncVersion::V2] {
            let dir = tempfile::tempdir().unwrap();
            let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
            state.popow_bootstrap = Some(fresh_popow());
            let peer = "127.0.0.1:19001".parse().unwrap();
            let now = Instant::now();
            let mut rx = crate::node::tests::connect_test_peer(&mut state, peer, now);
            state.registry.peers.get_mut(&peer).unwrap().sync_version = version;
            state.last_sync_broadcast = now - Duration::from_secs(60);
            let last_broadcast = state.last_sync_broadcast;
            state.enable_anchor_scheduler = true;

            crate::node::sync_helpers::send_initial_sync_info(&mut state, &peer, version, now);
            reply_to_sync(&mut state, peer, now);
            super::handle_sync_tick_at(&mut state, now);
            assert_eq!(sync_info_count(&mut rx), 0);
            assert_eq!(state.last_sync_broadcast, last_broadcast);
            assert!(state
                .coordinator
                .sync_state_mut()
                .not_synced_or_outdated(peer, now));
            assert!(state.registry.peers.contains_key(&peer));

            let proof = production_profile_popow_proof();
            let popow = state.popow_bootstrap.as_mut().unwrap();
            popow.mark_requested(peer, now);
            assert!(matches!(
                popow.on_proof_received(peer, proof.clone()),
                ergo_sync::popow_bootstrap::PopowProofOutcome::Verified(_)
            ));
            super::handle_sync_tick_at(&mut state, now);
            assert_eq!(
                sync_info_count(&mut rx),
                0,
                "one proof must not release quorum=2"
            );
            let other = "127.0.0.1:19002".parse().unwrap();
            let popow = state.popow_bootstrap.as_mut().unwrap();
            popow.mark_requested(other, now);
            assert!(matches!(
                popow.on_proof_received(other, proof),
                ergo_sync::popow_bootstrap::PopowProofOutcome::Verified(_)
            ));

            super::handle_sync_tick_at(&mut state, now);
            assert_eq!(
                state.popow_bootstrap.as_ref().unwrap().state(),
                ergo_sync::popow_bootstrap::PopowBootstrapState::Applied
            );
            assert_eq!(
                sync_info_count(&mut rx),
                1,
                "apply must release periodic sync in the same tick"
            );
            reply_to_sync(&mut state, peer, now + Duration::from_secs(1));
            assert_eq!(sync_info_count(&mut rx), 1);
            crate::node::sync_helpers::send_initial_sync_info(&mut state, &peer, version, now);
            assert_eq!(sync_info_count(&mut rx), 1);
        }
    }

    #[test]
    fn sync_info_without_popow_or_after_abandonment_sends_normally() {
        use std::time::{Duration, Instant};
        for abandoned in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
            if abandoned {
                let mut popow = fresh_popow();
                popow.mark_abandoned("proof could not be applied".into());
                state.popow_bootstrap = Some(popow);
            }
            let peer = "127.0.0.1:19001".parse().unwrap();
            let now = Instant::now();
            let mut rx = crate::node::tests::connect_test_peer(&mut state, peer, now);
            state.last_sync_broadcast = now - Duration::from_secs(60);
            super::handle_sync_tick_at(&mut state, now);
            assert_eq!(sync_info_count(&mut rx), 1);
            reply_to_sync(&mut state, peer, now);
            assert_eq!(sync_info_count(&mut rx), 1);
            crate::node::sync_helpers::send_initial_sync_info(
                &mut state,
                &peer,
                ergo_p2p::peer::SyncVersion::V2,
                now,
            );
            assert_eq!(sync_info_count(&mut rx), 1);
        }
    }

    #[test]
    fn resolve_install_anchor_dense_suffix_height_is_ready() {
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        let expected = store
            .get_header_id_at_height(DENSE_TIP_HEIGHT)
            .unwrap()
            .expect("popow indexes the dense suffix");
        assert_eq!(
            resolve_install_anchor(&store, DENSE_TIP_HEIGHT).unwrap(),
            InstallAnchor::Ready(expected),
        );
    }

    #[test]
    fn resolve_install_anchor_deferred_gap_resolves_to_ready_after_catchup() {
        // The deferred branch must actually RESOLVE: once bounded
        // forward catch-up writes the `HEADER_CHAIN_INDEX` row for the
        // anchor height, the very next call returns `Ready` with the
        // canonical id. Without this the Mode 4 install would defer
        // forever and the node would never leave bootstrap.
        //
        // Driven at a DENSE-range height whose index row is missing —
        // the shape a mid-flight index write leaves — because the
        // sparse-prefix gap is terminal by construction (see the
        // `unreachable` test below).
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        let canonical_id = store
            .get_header_id_at_height(DENSE_TIP_HEIGHT)
            .unwrap()
            .expect("popow indexes the dense suffix");
        store
            .test_remove_header_chain_index_row(DENSE_TIP_HEIGHT)
            .unwrap();
        assert_eq!(
            resolve_install_anchor(&store, DENSE_TIP_HEIGHT).unwrap(),
            InstallAnchor::Defer,
            "a gap INSIDE the dense range is reachable — retry, do not halt",
        );

        store
            .test_force_put_header_chain_index(DENSE_TIP_HEIGHT, &canonical_id)
            .unwrap();
        assert_eq!(
            resolve_install_anchor(&store, DENSE_TIP_HEIGHT).unwrap(),
            InstallAnchor::Ready(canonical_id),
            "a deferred gap must become Ready once catch-up indexes the height",
        );
    }

    // ----- error paths -----

    #[test]
    fn sync_tick_dense_header_tip_advanced_abandons_popow_without_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
        let seeded = ergo_state::test_helpers::seed_dense_mainnet_headers(&mut store, 1).unwrap();
        let (tip_height, tip_id) = *seeded.last().unwrap();
        let mut state = crate::node::tests::make_state_with_store(store);

        let proof = production_profile_popow_proof();
        let mut popow = ergo_sync::popow_bootstrap::PopowBootstrap::new(
            1,
            None,
            ergo_chain_spec::DifficultyParams::mainnet(),
        );
        let peer: ergo_p2p::peer::PeerId = "127.0.0.1:19001".parse().unwrap();
        let now = std::time::Instant::now();
        popow.mark_requested(peer, now);
        assert!(matches!(
            popow.on_proof_received(peer, proof),
            ergo_sync::popow_bootstrap::PopowProofOutcome::Verified(_)
        ));
        assert!(popow.quorum_reached());
        state.popow_bootstrap = Some(popow);
        assert!(!crate::node::sync_helpers::popow_blocks_sync_info(&state));

        super::drive_popow_bootstrap(&mut state, now);

        let store = state.store.as_utxo().unwrap();
        assert_eq!(store.chain_state().best_header_height, tip_height);
        assert_eq!(store.chain_state().best_header_id, tip_id);
        assert!(matches!(
            store.chain_state().header_availability,
            ergo_state::chain::HeaderAvailability::Dense
        ));
        assert!(matches!(
            state.popow_bootstrap.as_ref().unwrap().state(),
            ergo_sync::popow_bootstrap::PopowBootstrapState::Abandoned { reason }
                if reason.contains("store is not fresh")
        ));
        assert!(!crate::node::sync_helpers::popow_blocks_sync_info(&state));
        super::drive_popow_bootstrap(&mut state, now);
        assert!(state.popow_bootstrap.as_ref().unwrap().is_terminal());
    }

    #[test]
    fn resolve_install_anchor_sparse_prefix_height_is_unreachable_not_deferred() {
        // Composed Mode 4 bug guard. A snapshot anchor below the
        // proof's `dense_from_height` was previously classified as
        // `SparseGap` → "defer, catchup pending". But bounded forward
        // catch-up starts at `best_header_height + 1`, and
        // `rewrite_best_chain_into_index` stops its backward walk at
        // the first height whose index row already matches — so
        // nothing ever writes `HEADER_CHAIN_INDEX` below
        // `dense_from_height`. Deferring there is an infinite loop
        // that reports itself as healthy. It must be terminal.
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        assert_eq!(
            store.get_header_id_at_height(SPARSE_PREFIX_HEIGHT).unwrap(),
            None,
            "precondition: sparse prefix height is not in HEADER_CHAIN_INDEX",
        );
        assert!(
            !store
                .header_ids_at_height_all(SPARSE_PREFIX_HEIGHT)
                .unwrap()
                .is_empty(),
            "precondition: the header itself IS persisted — the gap is the INDEX",
        );
        assert_eq!(
            resolve_install_anchor(&store, SPARSE_PREFIX_HEIGHT).unwrap(),
            InstallAnchor::UnreachableGap {
                dense_from_height: PROOF_DENSE_FROM_HEIGHT,
            },
        );
    }

    #[test]
    fn resolve_install_anchor_above_header_tip_halts() {
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        assert_eq!(
            resolve_install_anchor(&store, DENSE_TIP_HEIGHT + 1).unwrap(),
            InstallAnchor::AboveTip,
            "an anchor past the validated header tip is a halt, never a deferral",
        );
    }

    // ----- reconstructed-tree retry (#319 review) -----

    fn synthetic_voter(port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            port,
        )
    }

    /// Drive a fresh `SnapshotBootstrap` to `ManifestVerified` for
    /// `(height, manifest_id)`, voted in by three synthetic peers
    /// starting at `first_port`. Mirrors the real handshake: quorum
    /// vote → `Selected` → `mark_manifest_requested` → trust check
    /// passes → `accept_verified_manifest`.
    fn verified_bootstrap(
        height: i32,
        manifest_id: [u8; 32],
        first_port: u16,
    ) -> ergo_sync::snapshot_bootstrap::SnapshotBootstrap {
        let mut boot = ergo_sync::snapshot_bootstrap::SnapshotBootstrap::new();
        for p in first_port..first_port + 3 {
            boot.on_snapshots_info(synthetic_voter(p), &[(height, manifest_id)]);
        }
        let (peer, h, mid) = boot
            .should_request_manifest()
            .expect("3 matching votes must clear quorum and select a voter");
        boot.mark_manifest_requested(peer, h, mid, std::time::Instant::now());
        boot.accept_verified_manifest(Vec::new());
        boot
    }

    #[test]
    fn install_reconstructed_snapshot_deferred_gap_restores_tree_for_retry() {
        // CodeRabbit #319 (PRRT_kwDOSmAf_c6feH2w): `reconstructed_tree.take()`
        // runs unconditionally at the top of `install_reconstructed_snapshot`.
        // Reconstruction is one-shot — `take_chunks()` and
        // `pending_manifest_bytes.take()` are already consumed by the time
        // this function runs — so an `InstallAnchor::Defer` early return that
        // does not put the tree back leaves `reconstructed_tree` `None`
        // forever: bootstrap can vote, verify, and reconstruct once, then
        // stall silently on every later tick.
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        let canonical_id = store
            .get_header_id_at_height(DENSE_TIP_HEIGHT)
            .unwrap()
            .expect("popow indexes the dense suffix");
        // Remove the dense-suffix index row so the anchor height resolves
        // to `Defer` rather than `Ready` (mirrors a mid-flight catchup gap).
        store
            .test_remove_header_chain_index_row(DENSE_TIP_HEIGHT)
            .unwrap();

        let header_bytes = store.get_header(&canonical_id).unwrap().unwrap();
        let header = read_header(&mut VlqReader::new(&header_bytes)).unwrap();
        let manifest_id = header.state_root.as_bytes()[..32].try_into().unwrap();
        let mut state = crate::node::tests::make_state_with_store(store);
        state.snapshot_bootstrap = verified_bootstrap(DENSE_TIP_HEIGHT as i32, manifest_id, 1);
        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes(manifest_id),
            tree_height: header.state_root.tree_height_byte(),
        });

        let metrics = state.executor.apply_phase_metrics();
        for _ in 0..2 {
            install_reconstructed_snapshot(&mut state);
            assert!(
                metrics.last_apply_age_ms().is_none(),
                "deferral must not record an apply"
            );
            assert!(!metrics.in_progress());
            assert_eq!(metrics.current_started_unix_ms(), 0);
        }

        assert!(
            state.reconstructed_tree.is_some(),
            "a Defer early return must restore reconstructed_tree so the next \
             tick can retry the install — dropping it here stalls bootstrap \
             forever, since reconstruction cannot re-run",
        );
        assert_eq!(
            state.snapshot_bootstrap.state(),
            BootstrapState::ManifestVerified {
                height: DENSE_TIP_HEIGHT as i32,
                manifest_id,
            },
            "Defer must not disturb the verified manifest — only retry the install",
        );

        // And the retry actually resolves: once the index row is written
        // (bounded forward catch-up completing), installation is attempted on the
        // very next tick and consumes the restored tree.
        state
            .store
            .as_utxo()
            .unwrap()
            .test_force_put_header_chain_index(DENSE_TIP_HEIGHT, &canonical_id)
            .unwrap();

        install_reconstructed_snapshot(&mut state);
        assert!(
            state.reconstructed_tree.is_none(),
            "install must consume the restored tree once the gap resolves",
        );
        assert!(
            state
                .executor
                .apply_phase_metrics()
                .last_apply_age_ms()
                .is_some(),
            "snapshot installation must be visible to live apply telemetry"
        );
    }

    /// The install holds up the loop, so its status has to be out before.
    #[test]
    fn the_status_is_published_before_a_snapshot_is_installed() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state_with_store(popow_sparse_store(&dir));
        let publisher = crate::snapshot::SnapshotPublisher::new(
            ergo_api::types::ApiInfo {
                agent_name: String::new(),
                node_name: String::new(),
                network: "mainnet".into(),
                version: String::new(),
                started_at_unix_ms: 0,
                uptime_seconds: 0,
                target_block_interval_ms: 120_000,
            },
            std::time::Instant::now(),
            ergo_api::types::ApiWeightFunction::Cost,
        );
        let status = publisher.handle();
        state.snapshot_publisher = Some(publisher);
        let published = |state: &mut crate::node::NodeState| {
            let before = status.load().publication_sequence;
            super::handle_sync_tick_at(state, std::time::Instant::now());
            status.load().publication_sequence - before
        };
        assert_eq!(published(&mut state), 1);
        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes([1; 32]),
            tree_height: 0,
        });
        assert_eq!(published(&mut state), 2);
    }

    #[test]
    fn snapshot_checkpoint_deferral_does_not_refresh_apply_telemetry() {
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);
        let id = store
            .get_header_id_at_height(DENSE_TIP_HEIGHT)
            .unwrap()
            .unwrap();
        let bytes = store.get_header(&id).unwrap().unwrap();
        let header = read_header(&mut VlqReader::new(&bytes)).unwrap();
        let manifest_id = header.state_root.as_bytes()[..32].try_into().unwrap();
        let mut state = crate::node::tests::make_state_with_store(store);
        state.snapshot_bootstrap = verified_bootstrap(DENSE_TIP_HEIGHT as i32, manifest_id, 1);
        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes(manifest_id),
            tree_height: header.state_root.tree_height_byte(),
        });
        state
            .executor
            .set_header_checkpoint(Some(ergo_sync::header_proc::HeaderCheckpoint {
                height: SPARSE_PREFIX_HEIGHT,
                block_id: [0xAA; 32],
            }));
        let metrics = state.executor.apply_phase_metrics();
        for _ in 0..2 {
            install_reconstructed_snapshot(&mut state);
            assert!(state.reconstructed_tree.is_some());
            assert!(state.snapshot_anchor_refusal_warned);
            assert!(metrics.last_apply_age_ms().is_none());
            assert!(!metrics.in_progress());
        }
        state.executor.set_header_checkpoint(None);
        install_reconstructed_snapshot(&mut state);
        assert!(
            metrics.last_apply_age_ms().is_some(),
            "store attempts must be timed"
        );
    }

    #[test]
    fn snapshot_reconstruction_attempt_updates_apply_telemetry() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(100, [0xAA; 32], 1);
        state.pending_manifest_bytes = Some(vec![1]);
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![]));
        let metrics = state.executor.apply_phase_metrics();
        assert!(metrics.last_apply_age_ms().is_none());
        super::drive_chunk_download(&mut state, std::time::Instant::now());
        assert!(metrics.last_apply_age_ms().is_some());
        assert!(!metrics.in_progress());
        assert_eq!(metrics.current_started_unix_ms(), 0);
        assert!(state.reconstructed_tree.is_none());
    }

    #[test]
    fn install_reconstructed_snapshot_unreachable_gap_rejects_latched_epoch_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = popow_sparse_store(&dir);

        let manifest_a = [0xAAu8; 32];
        let manifest_b = [0xBBu8; 32];
        let mut state = crate::node::tests::make_state_with_store(store);

        // A verifies first, at the sparse-prefix height (unreachable once a
        // NiPoPoW proof lands — this is exactly the install-time race).
        state.snapshot_bootstrap = verified_bootstrap(SPARSE_PREFIX_HEIGHT as i32, manifest_a, 1);
        assert_eq!(
            state.snapshot_bootstrap.state(),
            BootstrapState::ManifestVerified {
                height: SPARSE_PREFIX_HEIGHT as i32,
                manifest_id: manifest_a,
            },
        );

        // A fresh quorum now lands for B at a higher, reachable height.
        // `selected` flips to B; `verified` still latches A.
        for p in 10u16..13 {
            state
                .snapshot_bootstrap
                .on_snapshots_info(synthetic_voter(p), &[(DENSE_TIP_HEIGHT as i32, manifest_b)]);
        }

        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes(manifest_a),
            tree_height: 0,
        });

        install_reconstructed_snapshot(&mut state);

        assert_eq!(
            state.snapshot_bootstrap.state(),
            BootstrapState::Selected {
                height: DENSE_TIP_HEIGHT as i32,
                manifest_id: manifest_b,
            },
            "rejecting unreachable A must preserve B's quorum",
        );
        assert!(
            state.reconstructed_tree.is_none(),
            "UnreachableGap abandons this manifest/epoch on purpose — the \
             stale tree for A must not come back",
        );
    }

    #[test]
    fn recover_snapshot_bootstrap_clears_one_shot_state_and_reopens_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let manifest_id = [0xAA; 32];
        state.snapshot_bootstrap = verified_bootstrap(52_224, manifest_id, 1);
        for port in 1..=3u16 {
            state.snapshot_bootstrap.mark_queried(synthetic_voter(port));
        }
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![
            ergo_primitives::digest::Digest32::from_bytes([0x11; 32]),
        ]));
        state.pending_manifest_bytes = Some(vec![1, 2, 3]);
        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes(manifest_id),
            tree_height: 0,
        });

        let culprit = state.snapshot_bootstrap.verified_manifest_peer();
        let actions = recover_snapshot_bootstrap(&mut state, culprit);
        assert!(
            matches!(actions.as_slice(), [ergo_sync::coordinator::Action::Penalize { peer, .. }] if Some(*peer) == culprit)
        );

        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        assert!(state.reconstructed_tree.is_none());
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Querying);
        assert!(state.snapshot_bootstrap.should_query(&synthetic_voter(1)));
        assert!(state
            .snapshot_bootstrap
            .take_verified_manifest_bytes()
            .is_none());
    }

    #[test]
    fn recover_snapshot_bootstrap_many_voters_penalizes_recorded_server() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let id = [0xAA; 32];
        for port in 1..=32 {
            state
                .snapshot_bootstrap
                .on_snapshots_info(synthetic_voter(port), &[(100, id)]);
        }
        let server = state.snapshot_bootstrap.voters_for_selected_manifest()[1];
        state.snapshot_bootstrap.mark_manifest_requested(
            server,
            100,
            id,
            std::time::Instant::now(),
        );
        state.snapshot_bootstrap.accept_verified_manifest(vec![]);
        state.snapshot_bootstrap.take_verified_manifest_bytes();
        let culprit = state.snapshot_bootstrap.verified_manifest_peer();
        let actions = recover_snapshot_bootstrap(&mut state, culprit);
        assert!(
            matches!(actions.as_slice(), [ergo_sync::coordinator::Action::Penalize { peer, .. }] if *peer == server)
        );
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Querying);
        for port in 1..=32 {
            state
                .snapshot_bootstrap
                .on_snapshots_info(synthetic_voter(port), &[(100, id)]);
        }
        assert!(state.snapshot_bootstrap.should_request_manifest().is_none());
    }

    #[test]
    fn install_reconstructed_snapshot_store_refusal_halts_without_rotating_peers() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = popow_sparse_store(&dir);
        let canonical_id = store
            .get_header_id_at_height(DENSE_TIP_HEIGHT)
            .unwrap()
            .unwrap();
        store
            .test_force_set_best_full_block_unsafe(canonical_id, DENSE_TIP_HEIGHT)
            .unwrap();
        let mut state = crate::node::tests::make_state_with_store(store);
        let header_bytes = state.store.get_header(&canonical_id).unwrap().unwrap();
        let header = ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(
            &header_bytes,
        ))
        .unwrap();
        let manifest_id: [u8; 32] = header.state_root.as_bytes()[..32].try_into().unwrap();
        state.snapshot_bootstrap = verified_bootstrap(DENSE_TIP_HEIGHT as i32, manifest_id, 1);
        for port in 1..=3u16 {
            state.snapshot_bootstrap.mark_queried(synthetic_voter(port));
        }
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![
            ergo_primitives::digest::Digest32::from_bytes([0x11; 32]),
        ]));
        state.pending_manifest_bytes = Some(vec![1, 2, 3]);
        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes(manifest_id),
            tree_height: header.state_root.tree_height_byte(),
        });

        let voters = state.snapshot_bootstrap.voters_for_selected_manifest();
        install_reconstructed_snapshot(&mut state);
        assert_eq!(
            state.snapshot_bootstrap.voters_for_selected_manifest(),
            voters
        );
        assert!(state.snapshot_bootstrap.should_request_manifest().is_none());

        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        assert!(state.reconstructed_tree.is_none());
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Halted);
        assert!(state
            .snapshot_bootstrap
            .take_verified_manifest_bytes()
            .is_none());
    }

    #[test]
    fn install_reconstructed_snapshot_root_mismatch_halts() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let manifest_id = [0xAA; 32];
        state.snapshot_bootstrap = verified_bootstrap(52_224, manifest_id, 1);
        for port in 1..=3u16 {
            state.snapshot_bootstrap.mark_queried(synthetic_voter(port));
        }
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![
            ergo_primitives::digest::Digest32::from_bytes([0x11; 32]),
        ]));
        state.pending_manifest_bytes = Some(vec![1, 2, 3]);
        state.reconstructed_tree = Some(ergo_state::avl::snapshot_codec::ReconstructedTree {
            nodes: Vec::new(),
            root_label: ergo_primitives::digest::Digest32::from_bytes([0xBB; 32]),
            tree_height: 0,
        });

        install_reconstructed_snapshot(&mut state);

        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        assert!(state.reconstructed_tree.is_none());
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Halted);
    }

    #[test]
    fn a_stalled_chunk_download_looks_for_another_snapshot() {
        use ergo_sync::snapshot_bootstrap::CHUNK_SILENCE_LIMIT;
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(52_223, [0xAA; 32], 1);
        let id = ergo_primitives::digest::Digest32::from_bytes([0x11; 32]);
        let assembly = ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![id]);
        state.chunk_assembly = Some(assembly);
        state.pending_manifest_bytes = Some(vec![1, 2, 3]);
        let start = std::time::Instant::now();
        let before = start + CHUNK_SILENCE_LIMIT - std::time::Duration::from_millis(1);
        for now in [start, before] {
            super::drive_chunk_download(&mut state, now);
            assert!(state.chunk_assembly.is_some());
        }

        super::drive_chunk_download(&mut state, start + CHUNK_SILENCE_LIMIT);

        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Querying);
        assert!(state.snapshot_bootstrap.should_query(&synthetic_voter(1)));
    }

    #[test]
    fn offers_on_public_networks_count_at_snapshot_heights() {
        use ergo_chain_spec::NetworkParams;
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        for (params, any_height) in [
            (NetworkParams::MAINNET, false),
            (NetworkParams::TESTNET, false),
            (NetworkParams::DEVNET, true),
        ] {
            state.magic = params.magic;
            for (height, taken) in [
                (52_223, true),
                (52_224, any_height),
                (52_213, any_height),
                (522_239, true),
                (0, false),
                (-1, false),
            ] {
                let conflicts = super::snapshot_vote_conflicts(&state, height, &[1; 32]);
                assert_eq!(!conflicts, taken, "{params:?} {height}");
            }
        }
    }

    #[test]
    fn drive_chunk_download_missing_manifest_handoff_halts() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let manifest_id = [0xAA; 32];
        state.snapshot_bootstrap = verified_bootstrap(52_224, manifest_id, 1);
        state.utxo_bootstrap_enabled = true;
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![
            ergo_primitives::digest::Digest32::from_bytes([0x11; 32]),
        ]));

        super::drive_chunk_download(&mut state, std::time::Instant::now());

        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        assert!(state.reconstructed_tree.is_none());
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Halted);
    }

    #[test]
    fn reconstruction_local_error_halts_without_rotating_peers() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        state.snapshot_bootstrap = verified_bootstrap(100, [0xAA; 32], 1);
        let voters = state.snapshot_bootstrap.voters_for_selected_manifest();
        super::handle_snapshot_reconstruction_error(
            &mut state,
            ergo_state::store::StateError::Serialization("splice invariant".into()),
        );
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Halted);
        assert_eq!(
            state.snapshot_bootstrap.voters_for_selected_manifest(),
            voters
        );
        assert!(state.snapshot_bootstrap.should_request_manifest().is_none());
    }

    #[test]
    fn verified_snapshot_prefers_coverage_but_retries_a_silent_supplier_elsewhere() {
        use crate::node::extensions::receive_history;
        use crate::node::tests::{connect_test_peer, make_state};
        use ergo_p2p::extensions::{HistoryRange, HistoryRanges};
        use ergo_sync::snapshot_bootstrap::{ChunkAssembly, CHUNK_REQUEST_TIMEOUT};

        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let now = std::time::Instant::now();
        let voter = synthetic_voter(1);
        let suffix = ([10, 1, 0, 1], 9030).into();
        let mut old = connect_test_peer(&mut state, voter, now);
        let mut fresh = connect_test_peer(&mut state, suffix, now);
        let store = state.store.as_utxo_mut().unwrap();
        store.initialize_genesis(&[]).unwrap();
        let anchor_id =
            ergo_state::test_helpers::recovery_header(store, [0; 32], 1, 257, true, true);
        let one = HistoryRange::Inclusive { low: 1, high: 1 };
        for (peer, snapshots) in [(voter, HistoryRange::Empty), (suffix, one)] {
            state
                .registry
                .peers
                .get_mut(&peer)
                .unwrap()
                .extensions
                .agreed
                .history_ranges = true;
            receive_history(
                &mut state,
                peer,
                HistoryRanges {
                    anchor_height: 1,
                    anchor_id,
                    ranges: [one, one, one, one, snapshots],
                },
                now,
            );
        }
        assert!(state.snapshot_bootstrap.distinct_votes().is_empty());
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(1, [0xAA; 32], 1);
        for p in [2, 3] {
            state
                .snapshot_bootstrap
                .on_peer_disconnect(&synthetic_voter(p));
        }
        let chunk = ergo_primitives::digest::Digest32::from_bytes([0xBB; 32]);
        state.chunk_assembly = Some(ChunkAssembly::new(vec![chunk]));
        state.pending_manifest_bytes = Some(vec![]);
        super::drive_chunk_download(&mut state, now);
        assert_eq!(
            fresh.try_recv().unwrap().code,
            ergo_p2p::message::CODE_GET_UTXO_CHUNK
        );
        assert!(old.try_recv().is_err());
        super::drive_chunk_download(&mut state, now + CHUNK_REQUEST_TIMEOUT);
        assert_eq!(
            old.try_recv().unwrap().code,
            ergo_p2p::message::CODE_GET_UTXO_CHUNK
        );
        assert!(fresh.try_recv().is_err());
        assert_eq!(
            state.snapshot_bootstrap.voters_for_selected_manifest(),
            [voter]
        );
    }

    #[test]
    fn silent_covered_non_voter_stalls_download_after_voters_disconnect() {
        use crate::node::extensions::receive_history;
        use crate::node::tests::{connect_test_peer, make_state};
        use ergo_p2p::extensions::{HistoryRange, HistoryRanges};
        use ergo_sync::snapshot_bootstrap::{ChunkAssembly, CHUNK_SILENCE_LIMIT};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let now = Instant::now();
        let suffix = ([10, 1, 0, 1], 9030).into();
        let mut requests = connect_test_peer(&mut state, suffix, now);
        state
            .registry
            .peers
            .get_mut(&suffix)
            .unwrap()
            .extensions
            .agreed
            .history_ranges = true;
        let store = state.store.as_utxo_mut().unwrap();
        store.initialize_genesis(&[]).unwrap();
        let hint = HistoryRanges {
            anchor_height: 1,
            anchor_id: ergo_state::test_helpers::recovery_header(
                store, [0; 32], 1, 257, true, true,
            ),
            ranges: [HistoryRange::Inclusive { low: 1, high: 1 }; 5],
        };
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(1, [0xAA; 32], 1);
        for p in 1..=3 {
            state
                .snapshot_bootstrap
                .on_peer_disconnect(&synthetic_voter(p));
        }
        let chunk = ergo_primitives::digest::Digest32::from_bytes([0xBB; 32]);
        state.chunk_assembly = Some(ChunkAssembly::new(vec![chunk]));
        state.pending_manifest_bytes = Some(vec![]);

        // A connected peer with no coverage claim does not start the clock.
        super::drive_chunk_download(&mut state, now);
        let start = now + CHUNK_SILENCE_LIMIT;
        super::drive_chunk_download(&mut state, start);
        assert!(state.chunk_assembly.is_some());
        assert!(requests.try_recv().is_err());

        // Keep the claim fresh, but never answer a chunk request.
        for secs in (0..CHUNK_SILENCE_LIMIT.as_secs()).step_by(120) {
            let at = start + Duration::from_secs(secs);
            receive_history(&mut state, suffix, hint, at);
            super::drive_chunk_download(&mut state, at);
            assert_eq!(
                requests.try_recv().unwrap().code,
                ergo_p2p::message::CODE_GET_UTXO_CHUNK
            );
        }
        let deadline = start + CHUNK_SILENCE_LIMIT;
        super::drive_chunk_download(&mut state, deadline - Duration::from_millis(1));
        assert!(state.chunk_assembly.is_some());
        super::drive_chunk_download(&mut state, deadline);
        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        // No votes remain. Discovery can start again with a fresh peer.
        assert_eq!(state.snapshot_bootstrap.state(), BootstrapState::Idle);
        assert!(state.snapshot_bootstrap.should_query(&synthetic_voter(4)));
    }

    #[test]
    fn drive_chunk_download_excluded_supplier_skips_archive_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(100, [0xAA; 32], 1);
        let bad_server = synthetic_voter(1);
        let now = std::time::Instant::now();
        state
            .peer_manager
            .register_outbound(bad_server, now)
            .unwrap();
        state.peer_manager.mark_tcp_connected(&bad_server);
        let mut spec = state.our_handshake.peer_spec.clone();
        spec.features.push(ergo_p2p::handshake::PeerFeature::Mode {
            state_type: 0,
            verify_tx: true,
            nipopow: None,
            blocks_to_keep: -1,
        });
        state
            .peer_manager
            .complete_handshake(&bad_server, spec, None, now)
            .unwrap();
        assert_eq!(
            state.peer_manager.block_section_capable_peers(now),
            vec![bad_server]
        );
        let (tx, mut rx) = crate::peer_loop::outbound::channel(1);
        state.registry.peers.insert(
            bad_server,
            crate::node::PeerRuntime {
                extensions: Default::default(),
                sync_version: ergo_p2p::peer::SyncVersion::V2,
                outbound_tx: tx,
            },
        );
        // With no remaining voters, the archive fallback is the only candidate.
        state.snapshot_bootstrap.evict_snapshot_supplier(bad_server);
        state
            .snapshot_bootstrap
            .on_peer_disconnect(&synthetic_voter(2));
        state
            .snapshot_bootstrap
            .on_peer_disconnect(&synthetic_voter(3));
        let chunk = ergo_primitives::digest::Digest32::from_bytes([0xBB; 32]);
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![
            chunk,
        ]));
        state.pending_manifest_bytes = Some(vec![]);
        super::drive_chunk_download(&mut state, now);
        assert!(rx.try_recv().is_err());
        assert_eq!(
            state.chunk_assembly.as_ref().unwrap().next_to_request(),
            vec![chunk]
        );
    }

    #[test]
    fn manifest_retry_exhausted_voters_queries_fresh_supplier() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(100, [0xAA; 32], 1);
        state.snapshot_bootstrap.retry_verified_manifest().unwrap();
        for port in 1..=3 {
            state
                .snapshot_bootstrap
                .on_peer_disconnect(&synthetic_voter(port));
        }
        let peer = synthetic_voter(4);
        let now = std::time::Instant::now();
        state.peer_manager.register_outbound(peer, now).unwrap();
        state.peer_manager.mark_tcp_connected(&peer);
        let mut spec = state.our_handshake.peer_spec.clone();
        spec.features.push(ergo_p2p::handshake::PeerFeature::Mode {
            state_type: 0,
            verify_tx: true,
            nipopow: None,
            blocks_to_keep: -1,
        });
        state
            .peer_manager
            .complete_handshake(&peer, spec, None, now)
            .unwrap();
        let (tx, mut rx) = crate::peer_loop::outbound::channel(1);
        state.registry.peers.insert(
            peer,
            crate::node::PeerRuntime {
                extensions: Default::default(),
                sync_version: ergo_p2p::peer::SyncVersion::V2,
                outbound_tx: tx,
            },
        );
        super::request_snapshots_info_fan_out(&mut state);
        assert_eq!(
            rx.try_recv().unwrap().code,
            ergo_p2p::message::CODE_GET_SNAPSHOTS_INFO
        );
        assert_eq!(
            state.snapshot_bootstrap.state(),
            BootstrapState::Selected {
                height: 100,
                manifest_id: [0xAA; 32],
            }
        );
        super::request_snapshots_info_fan_out(&mut state);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn reconstruction_manifest_metadata_error_retries_same_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state_with_store(popow_sparse_store(&dir));
        let height = DENSE_TIP_HEIGHT as i32;
        let id = [0xAA; 32];
        state.utxo_bootstrap_enabled = true;
        state.snapshot_bootstrap = verified_bootstrap(height, id, 1);
        let server = state.snapshot_bootstrap.verified_manifest_peer().unwrap();
        state
            .peer_manager
            .register_outbound(server, std::time::Instant::now())
            .unwrap();
        state.snapshot_bootstrap.take_verified_manifest_bytes();
        state.pending_manifest_bytes = Some(vec![1]);
        state.chunk_assembly = Some(ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![]));
        super::handle_snapshot_reconstruction_error(
            &mut state,
            ergo_state::store::StateError::InvalidSnapshotManifest("separator mismatch".into()),
        );
        assert_eq!(
            state.peer_manager.get(&server).unwrap().score.raw_score(),
            10
        );
        assert!(state.snapshot_bootstrap.supplier_excluded(&server));
        assert!(state.chunk_assembly.is_none());
        assert!(state.pending_manifest_bytes.is_none());
        assert!(state
            .snapshot_bootstrap
            .take_verified_manifest_bytes()
            .is_none());
        let (replacement, retry_height, retry_id) =
            state.snapshot_bootstrap.should_request_manifest().unwrap();
        assert_ne!(replacement, server);
        assert_eq!((retry_height, retry_id), (height, id));
        let (tx, mut rx) = crate::peer_loop::outbound::channel(1);
        state.registry.peers.insert(
            replacement,
            crate::node::PeerRuntime {
                extensions: Default::default(),
                sync_version: ergo_p2p::peer::SyncVersion::V2,
                outbound_tx: tx,
            },
        );
        super::drive_manifest_request(&mut state, std::time::Instant::now());
        assert_eq!(
            rx.try_recv().unwrap().code,
            ergo_p2p::message::CODE_GET_MANIFEST
        );
        assert_eq!(
            state.snapshot_bootstrap.state(),
            BootstrapState::ManifestRequested {
                peer: replacement,
                height,
                manifest_id: id,
            }
        );
    }

    #[test]
    fn reconstruction_manifest_third_distinct_server_rejects_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let id = [0xAA; 32];
        state.snapshot_bootstrap = verified_bootstrap(100, id, 1);
        let mut failed = std::collections::HashSet::new();
        for count in 1..=3 {
            let server = state.snapshot_bootstrap.verified_manifest_peer().unwrap();
            assert!(failed.insert(server));
            state
                .peer_manager
                .register_outbound(server, std::time::Instant::now())
                .unwrap();
            super::handle_snapshot_reconstruction_error(
                &mut state,
                ergo_state::store::StateError::InvalidSnapshotManifest("separator mismatch".into()),
            );
            assert_eq!(
                state.peer_manager.get(&server).unwrap().score.raw_score(),
                10
            );
            state.peer_manager.disconnect(&server);
            if count < 3 {
                let (replacement, height, retry_id) =
                    state.snapshot_bootstrap.should_request_manifest().unwrap();
                assert!(!failed.contains(&replacement));
                assert_eq!((height, retry_id), (100, id));
                state.snapshot_bootstrap.mark_manifest_requested(
                    replacement,
                    height,
                    retry_id,
                    std::time::Instant::now(),
                );
                state.snapshot_bootstrap.accept_verified_manifest(vec![]);
            }
        }
        for port in 1..=3 {
            state
                .snapshot_bootstrap
                .on_snapshots_info(synthetic_voter(port + 10), &[(100, id)]);
        }
        assert!(state.snapshot_bootstrap.should_request_manifest().is_none());
    }

    #[test]
    fn large_chunks_are_accepted_only_while_chunks_are_outstanding() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        state.utxo_bootstrap_enabled = true;
        let (id, peer, now) = (
            ergo_primitives::digest::Digest32::from_bytes([1; 32]),
            ([10, 0, 0, 1], 9030).into(),
            std::time::Instant::now(),
        );
        super::drive_chunk_download(&mut state, now);
        assert!(!state.event_byte_budget.accepts_large_chunks());

        let mut assembly = ergo_sync::snapshot_bootstrap::ChunkAssembly::new(vec![id]);
        assembly.mark_requested(id, peer, now);
        state.chunk_assembly = Some(assembly);
        state.pending_manifest_bytes = Some(Vec::new());
        super::drive_chunk_download(&mut state, now);
        assert!(state.event_byte_budget.accepts_large_chunks());

        let assembly = state.chunk_assembly.as_mut().unwrap();
        assembly.on_chunk_received(peer, id, vec![1]);
        assert!(assembly.take_chunks().is_some());
        super::drive_chunk_download(&mut state, now);
        assert!(!state.event_byte_budget.accepts_large_chunks());
    }
}
