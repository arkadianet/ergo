//! Anchor-aware SyncInfo dispatch, hedged RequestModifier fan-out, and
//! shared IBD auto-exit logic.
//!
//! Helpers shared by the action loop's sync paths:
//!
//! - `maybe_exit_ibd` — after a full block is applied, exit IBD durability
//!   mode once the full-block tip is within 10 of the header tip.
//! - `try_send_anchor_sync_info` — Step C+D crafted single-anchor V1
//!   SyncInfo for a peer, falling back to the standard tip-tail
//!   payload via the caller when the anchor path is not eligible.
//! - `hedge_request_modifiers` — duplicate `RequestModifier`
//!   actions to a few least-loaded hedge peers (registered as
//!   late-acceptable senders) so a slow primary can't stall a
//!   download window.

use ergo_p2p::message;
use ergo_p2p::peer::{PeerId, SyncVersion};
use ergo_state::persist::TIP_BLOCKS_PER_DURABLE_COMMIT;
use ergo_state::{ChainStateRead, StateBackendKind};
use ergo_sync::coordinator::Action;
use std::time::Instant;
use tracing::{info, warn};

use super::{send_to_peer, NodeState};

/// Scala's `sendSync` waits for a proof while bootstrap is enabled and
/// history has no best header (ErgoNodeViewSynchronizer.scala:343-347).
/// Its reply path suppresses empty sync info too (:367-371). Reducer
/// presence means bootstrap was enabled at boot; terminal abandonment
/// releases this gate so ordinary sync can recover.
pub(super) fn popow_blocks_sync_info(state: &NodeState) -> bool {
    state.popow_bootstrap.as_ref().is_some_and(|popow| {
        popow.is_active(state.store.chain_state_meta().best_header_height == 0)
    })
}

/// Dispatch the handshake's initial sync without consuming the peer's sync
/// cadence while fresh NiPoPoW bootstrap is waiting for proofs.
pub(super) fn send_initial_sync_info(
    state: &mut NodeState,
    peer: &PeerId,
    sync_version: ergo_p2p::peer::SyncVersion,
    now: Instant,
) {
    if popow_blocks_sync_info(state) {
        return;
    }
    if super::header_ranges::try_request(state, *peer, now) {
        return;
    }
    if !try_send_anchor_sync_info(state, peer, now) {
        match ergo_sync::coordinator::build_sync_info_payload(sync_version, &state.store) {
            Ok(payload) => {
                if !send_to_peer(state, peer, message::CODE_SYNC_INFO, payload) {
                    return;
                }
            }
            Err(e) => {
                tracing::warn!(peer = %peer, error = %e, "failed to serialize SyncInfo; skipping send");
                return;
            }
        }
    }
    state
        .coordinator
        .sync_state_mut()
        .mark_sync_sent(*peer, now);
}

/// Step C+D — try to send a crafted single-anchor SyncInfo to `peer`,
/// returning `true` if the anchor path was used. Falls through to
/// `false` (caller sends the standard `build_sync_info_payload`)
/// when the feature is disabled, the anchor map snapshot is
/// contended, or no eligible anchor is available above our tip.
///
/// Eligibility for the anchor path:
///   1. `enable_anchor_scheduler` flag is on,
///   2. `AnchorMap::try_verified_snapshot` returns `Some`,
///   3. `AnchorScheduler::assign_for_peer` returns `Some`.
///
/// **Step D change (vs the original v3 design doc):** the REST-
/// capability gate is dropped. The anchored SyncInfo is just a
/// crafted V1 message; Scala peers process it via
/// `compareV1`/`continuationIdsV1` regardless of whether THEY
/// advertise REST. REST is only needed for *building* the anchor
/// map (Step B), not for *consuming* it. Sending anchors to all
/// connected peers is the only way to hit the doc's "60 peers ×
/// 400 = 24,000 IDs in flight per round-trip" throughput ceiling
/// — restricting to 5-7 REST advertisers caps the gain at ~12% of
/// the design's potential.
///
/// On success, the V1 SyncInfo wire payload contains exactly one
/// header ID — the anchor — which Scala's `compareV1` /
/// `continuationIdsV1` interprets as a `Fork` request and answers
/// with up to `MaxInvObjects = 400` novel header IDs starting from
/// that anchor.
pub(super) fn try_send_anchor_sync_info(
    state: &mut NodeState,
    peer: &PeerId,
    now: Instant,
) -> bool {
    if popow_blocks_sync_info(state) || !state.enable_anchor_scheduler {
        return false;
    }
    // **Bridge reservation**: a deterministic subset of the connected
    // peer set is held on the tip-tail SyncInfo path. This is
    // essential — an anchored peer responds with headers starting
    // AT the anchor (≥ our_tip + ANCHOR_INTERVAL above tip), so
    // without at least one bridge peer nobody ships the gap
    // `our_tip+1..our_tip+ANCHOR_INTERVAL-1` and the orphan buffer
    // accumulates parent-less headers indefinitely.
    //
    // Selection: rank every connected peer by a stable hash of its
    // socket address; the bottom `max(1, peer_count / 8)` peers by
    // hash are bridges. This guarantees AT LEAST ONE bridge peer
    // any time at least one peer is connected. A
    // `hash(peer) % 8 == 0` heuristic would deterministically yield
    // zero bridges with small or unlucky peer sets. Cost per call:
    // O(N log N) sort over ≤100 peers — negligible vs network IO.
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let connected: Vec<PeerId> = state
        .peer_manager
        .connected_peers()
        .map(|p| p.addr)
        .collect();
    if connected.is_empty() {
        return false;
    }
    let bridges_needed = (connected.len() / 8).max(1);
    let mut hashed: Vec<(u64, PeerId)> = connected
        .iter()
        .map(|p| {
            let mut h = DefaultHasher::new();
            p.hash(&mut h);
            (h.finish(), *p)
        })
        .collect();
    hashed.sort_by_key(|(h, _)| *h);
    let is_bridge = hashed[..bridges_needed].iter().any(|(_, p)| p == peer);
    if is_bridge {
        return false;
    }
    let snapshot = match state.anchor_map.try_verified_snapshot() {
        Some(s) => s,
        None => return false,
    };
    let our_tip = state.store.chain_state_meta().best_header_height;
    let assignment = state
        .anchor_scheduler
        .assign_for_peer(*peer, our_tip, &snapshot, now);
    let (_h, anchor_id) = match assignment {
        Some(p) => p,
        None => return false,
    };
    // A single anchor id can never exceed the sync-info cap, so this
    // serialize is infallible in practice; on the unreachable error we
    // simply don't send (report "not sent") rather than emit a bad frame.
    match message::serialize_sync_info(&message::SyncInfo::V1 {
        header_ids: vec![anchor_id],
    }) {
        Ok(payload) => {
            send_to_peer(state, peer, message::CODE_SYNC_INFO, payload);
            true
        }
        Err(_) => false,
    }
}

/// Post-header SyncInfo for a peer that delivered a header we requested.
///
/// Sends the next anchor when the anchored scheduler has one for this
/// peer, otherwise the tip-tail SyncInfo in the peer's version. Sending
/// tip-tail to every peer instead causes massive Inv duplication (one
/// peer's tip-tail response overlaps another's anchored response), so the
/// anchored path is tried first. `mark_sync_sent` fires either way so the
/// sync throttle accounts for the dispatch. A peer that is no longer
/// registered gets nothing.
pub(super) fn send_post_header_sync_info(
    state: &mut NodeState,
    peer: PeerId,
    now: Instant,
    out: &mut Vec<Action>,
) {
    if !state.registry.peers.contains_key(&peer) {
        return;
    }
    if super::header_ranges::try_request(state, peer, now) {
        return;
    }
    if !try_send_anchor_sync_info(state, &peer, now) {
        if let Some(rt) = state.registry.peers.get(&peer) {
            let payload_res = match rt.sync_version {
                SyncVersion::V2 => {
                    // The full form, as Scala v6.0.8 sends after headers
                    // (ergo eacb8cbf3): a recent window alone never tells a
                    // peer where a deeper fork branches off.
                    let mut headers = state
                        .executor
                        .cached_header_bytes(ergo_sync::coordinator::V2_SYNC_RECENT_HEADERS);
                    ergo_sync::coordinator::append_deep_sync_headers(&state.store, &mut headers);
                    message::serialize_sync_info(&message::SyncInfo::V2 { headers })
                }
                SyncVersion::V1 => {
                    ergo_sync::coordinator::build_sync_info_payload(rt.sync_version, &state.store)
                }
            };
            match payload_res {
                Ok(payload) => out.push(Action::SendToPeer {
                    peer,
                    code: message::CODE_SYNC_INFO,
                    payload,
                }),
                Err(e) => warn!(
                    peer = %peer,
                    error = %e,
                    "failed to serialize SyncInfo; skipping send"
                ),
            }
        }
    }
    state.coordinator.sync_state_mut().mark_sync_sent(peer, now);
}

/// Hedge `RequestModifier` dispatch. After `on_inv` registers
/// `primary` as the owner of the admitted IDs, duplicate the
/// `RequestModifier` action to `HEDGE_PEERS` additional peers chosen
/// by lowest in-flight count, and register them as hedge senders via
/// `delivery.register_hedge_peers`. Their responses will be accepted
/// via the `late_delivery_allowed` path; first valid delivery wins,
/// subsequent are `Ignore` (not `Spam`).
///
/// Resource cost: each hedge dispatch adds one `RequestModifier`
/// message + one `Modifier` response per hedge peer per ID set. With
/// HEDGE_PEERS=2 and ~400 IDs per Inv, that's 2× extra wire traffic
/// per Inv. Bounded by `MAX_IN_FLIGHT_PER_PEER` on the primary side
/// and natural socket back-pressure on hedge peers (their inflight
/// counts are NOT incremented for hedged registrations — acceptable
/// for the IBD case where hedge fanout is bursty, not sustained).
const HEDGE_PEERS: usize = 2;

pub(super) fn hedge_request_modifiers(
    state: &mut NodeState,
    actions: Vec<Action>,
    primary: PeerId,
) -> Vec<Action> {
    let mut out = Vec::with_capacity(actions.len() + actions.len() * HEDGE_PEERS);
    for action in actions {
        match &action {
            Action::SendToPeer {
                peer,
                code,
                payload,
            } if *code == message::CODE_REQUEST_MODIFIER && *peer == primary => {
                // Decode IDs from the RequestModifier payload (which is
                // an InvData wire form per Scala spec).
                // Sections beside the best chain stay with their announcer:
                // other peers may not have them.
                if let Some(inv) = ergo_p2p::message::deserialize_inv(payload)
                    .ok()
                    .filter(|inv| {
                        !inv.ids
                            .iter()
                            .any(|id| state.coordinator.is_side_section(id))
                    })
                {
                    // Pick K hedge peers (least-loaded, excluding primary).
                    let hedge_peers = pick_hedge_peers(state, primary, HEDGE_PEERS, &inv);
                    if !hedge_peers.is_empty() {
                        // Register hedge peers as late-acceptable for
                        // these IDs so their responses Accept.
                        state.coordinator.delivery_mut().register_hedge_peers(
                            inv.type_id,
                            &inv.ids,
                            &hedge_peers,
                            Instant::now(),
                        );
                        // Emit a duplicate RequestModifier per hedge peer.
                        for hp in hedge_peers {
                            out.push(Action::SendToPeer {
                                peer: hp,
                                code: *code,
                                payload: payload.clone(),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
        out.push(action);
    }
    out
}

/// Pick `n` peers from the connected set (excluding `exclude`) ranked
/// by lowest in-flight count. Less-loaded peers are likely faster to
/// respond, so the hedge race favours them.
fn pick_hedge_peers(
    state: &NodeState,
    exclude: PeerId,
    n: usize,
    inv: &ergo_p2p::types::InvData,
) -> Vec<PeerId> {
    let mut peers: Vec<(PeerId, usize)> = state
        .peer_manager
        .connected_peers()
        .map(|p| p.addr)
        .filter(|p| *p != exclude)
        // Hedges are optional. Avoid duplicating a batch to someone who
        // explicitly lacks a requested height. The primary is unaffected.
        .filter(|p| {
            state.registry.peers.get(p).is_some_and(|runtime| {
                !ergo_p2p::types::ModifierTypeId::is_block_body_section(inv.type_id)
                    || runtime.extensions.checked_history().is_none()
                    || !inv.ids.iter().any(|id| {
                        state.coordinator.section_coverage(p, inv.type_id, id) == Some(false)
                    })
            })
        })
        .map(|p| (p, state.coordinator.delivery().inflight_count(&p)))
        .collect();
    peers.sort_by_key(|(_, cnt)| *cnt);
    peers.into_iter().take(n).map(|(p, _)| p).collect()
}

/// Exit IBD durability mode once the full-block tip is close to the header
/// tip, and give back the memory that only a sync needs.
///
/// Only change modes after the applied tip has advanced.
pub(super) fn maybe_exit_ibd(store: &mut StateBackendKind, fb_before: u32, fb: u32, bh: u32) {
    if fb <= fb_before || bh == 0 || bh.saturating_sub(fb) >= 10 {
        return;
    }
    let result = match &mut *store {
        StateBackendKind::Utxo(s) if s.ibd_mode() => {
            s.set_ibd_mode(false, TIP_BLOCKS_PER_DURABLE_COMMIT)
        }
        StateBackendKind::Digest(s) if s.ibd_mode() => {
            s.set_ibd_mode(false, TIP_BLOCKS_PER_DURABLE_COMMIT)
        }
        _ => return,
    };
    if let Err(error) = result {
        tracing::error!(%error, "IBD durability boundary failed, retaining IBD mode");
        return;
    }
    if let Some(s) = store.as_utxo_mut() {
        s.shrink_node_cache();
    }
    info!(
        gap = bh.saturating_sub(fb),
        blocks_per_flush = TIP_BLOCKS_PER_DURABLE_COMMIT,
        "IBD complete"
    );
}
