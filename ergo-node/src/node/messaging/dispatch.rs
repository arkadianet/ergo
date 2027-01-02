//! Per-frame message dispatch: throttle check, then one match arm per
//! `message::CODE_*` opcode. The three arms with substantial per-batch
//! logic (`CODE_INV`, `CODE_MODIFIER`, `CODE_PEERS`) are factored into
//! named helpers below, all following the same `&mut NodeState -> Vec<Action>`
//! convention as `handle_message` itself.
//!
//! # Progress classification
//!
//! Dispatch is also where a frame is classified as carrying protocol
//! *progress*, via [`note_progress`]. Progress — not "any valid frame" —
//! is what resets a peer's `INACTIVE_TIMEOUT` clock
//! (`ergo_p2p::peer::PeerInfo::last_progress`). A frame counts as progress
//! when it passed the throughput throttle above, deserialized, and did
//! something for us: advertised or delivered modifiers, asked for
//! modifiers we actually served, carried non-empty chain information, or
//! gossiped a dialable address.
//!
//! **Scope.** This is an operational fix, not a DoS control. It reclaims
//! slots from peers that are stuck, misconfigured, or too dumb to sync —
//! the observed failure mode — and it raises the floor on what a
//! slot-holder must do. It does NOT defeat a deliberate attacker: roughly
//! 40 bytes every nine minutes still holds a slot, because the cheapest
//! qualifying frames are indistinguishable from an honest peer's. Known
//! residual paths, all deliberate:
//!
//! - a well-formed one-header `SyncInfo`, which is exactly what an honest
//!   idle neighbour sends and cannot be excluded without evicting it;
//! - a `RequestModifier` for a modifier we do have, e.g. a header id the
//!   attacker replays from our own `Inv`;
//! - a one-entry `Peers` reply naming any dialable address.
//!
//! Bounding a determined attacker is `max_inbound` plus per-IP and subnet
//! limits' job, not this timer's. The deny-list here is deliberately
//! small — the honest-peer cost of a false eviction is much higher than
//! the cost of a slightly cheaper trickle.

use crate::node::section_serving::{servable_section_result, serving_sentinel};
use ergo_p2p::extensions::{DeclineReason, ExtensionMessage};
use std::collections::HashSet;
use std::time::Instant;

use ergo_p2p::handshake::PeerSpec;
use ergo_p2p::message;
use ergo_p2p::peer::{PeerId, Penalty, SyncVersion};
use ergo_p2p::peer_manager::{MAX_ACCEPTED_PEER_SPECS, MAX_SHARED_PEER_SPECS};
use ergo_p2p::throttle::LimiterVerdict;
use ergo_p2p::types::{InvData, ModifierTypeId, ModifiersData};
use ergo_primitives::digest::Digest32;
use ergo_state::{ChainStateRead, HeaderSectionStore};
use ergo_sync::coordinator::{Action, TxDelivery, TxSource};
use tracing::{debug, info, warn};

use super::super::{
    admit_delivered_transaction, hedge_request_modifiers, send_post_header_sync_info, send_to_peer,
    NodeState,
};
use super::{manifest, popow, utxo_chunk};

/// Record that this frame carried protocol progress, resetting the peer's
/// idle-timeout clock. See the module-level "Progress classification"
/// notes for what qualifies; call it only after the frame has cleared the
/// throttle and deserialized.
fn note_progress(state: &mut NodeState, peer: &PeerId, now: Instant) {
    state.peer_manager.note_progress(peer, now);
}

fn validate_modifier_type_prefix(payload: &[u8]) -> Result<(), message::MessageError> {
    let Some(type_id) = payload.first().copied() else {
        return Ok(());
    };
    if ModifierTypeId::from_byte(type_id).is_none() {
        return Err(message::MessageError::UnknownModifierType(type_id));
    }
    Ok(())
}

/// What follows from a Modifiers message that holds none. One that says so is
/// an answer: Scala nodes up to 6.0.8 send it when the modifier asked for does
/// not fit a message. It is no progress, and the delivery tracker asks another
/// peer in its time. Any other is malformed.
pub(in crate::node) fn undelivered_modifiers(
    peer: PeerId,
    error: &message::MessageError,
) -> Vec<Action> {
    if matches!(error, message::MessageError::EmptyModifiers) {
        debug!(peer = %peer, "Modifiers message without modifiers");
        return Vec::new();
    }
    warn!(peer = %peer, error = %error, "bad Modifier");
    vec![Action::Penalize {
        peer,
        penalty: Penalty::Misbehavior,
    }]
}

pub(in crate::node) fn admit_frame(
    state: &mut NodeState,
    peer: PeerId,
    code: u8,
    payload: &[u8],
    now: Instant,
) -> Result<(), Vec<Action>> {
    if matches!(code, message::CODE_INV | message::CODE_MODIFIER) {
        if let Err(e) = validate_modifier_type_prefix(payload) {
            warn!(peer = %peer, code = code, error = %e, "unknown modifier type");
            return Err(vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }]);
        }
    }

    // Per-peer throughput cap. Payload size + header bytes (9) approximate the
    // on-wire cost; precise framing size isn't necessary for rate bounding.
    //
    // The byte cap bounds what a peer sends of its own accord. The answers to
    // our own requests do not count: how large they are and how fast they come
    // was our choice, and this node limits what it asks for
    // (`DeliveryTracker::section_room`). Dropping one would make our delivery
    // checker blame the peer for a drop we caused, and counting it would leave
    // no room for the peer's next `SyncInfo` or `Inv`. An answer stays an
    // answer when it is late, or when another peer was faster. It is one per
    // request.
    //
    // The message cap applies to all. Bytes that do not hash to their id are
    // penalized downstream in `handle_modifier_batch`. Read-side memory is
    // bounded by the shared byte budget with TCP backpressure (#279/#283),
    // which parks the reader instead of discarding data.
    let frame_bytes = payload.len().saturating_add(9);
    let asked = asked_bytes(state, &peer, code, payload).min(frame_bytes);
    let charge = u32::try_from(frame_bytes - asked).unwrap_or(u32::MAX);
    match state.throttle.check_and_record(peer, now, charge) {
        LimiterVerdict::Ok => {}
        // Mostly an answer; what else it holds is penalized item by item.
        LimiterVerdict::ByteRateExceeded if asked > frame_bytes / 2 => {
            state.throttle.record_admitted_over_cap(peer, now, charge);
        }
        LimiterVerdict::MessageRateExceeded | LimiterVerdict::ByteRateExceeded => {
            warn!(peer = %peer, code = code, "throttle exceeded; dropping frame");
            return Err(vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }]);
        }
    }
    Ok(())
}

#[tracing::instrument(
    name = "msg",
    level = "debug",
    skip_all,
    fields(peer = %peer, code = code, bytes = payload.len()),
)]
pub(in crate::node) fn handle_message(
    state: &mut NodeState,
    peer: PeerId,
    code: u8,
    payload: &[u8],
    now: Instant,
) -> Vec<Action> {
    if let Err(actions) = admit_frame(state, peer, code, payload, now) {
        return actions;
    }
    match code {
        message::CODE_SYNC_INFO => match message::deserialize_sync_info(payload) {
            Ok(sync_info) => {
                // Scala PerPeerSyncLockTime: drop inbound SyncInfo that
                // arrives within 100 ms of the last accepted one from
                // this peer (deserialize already succeeded — anti-spam
                // only gates classification / reciprocal reply).
                if !state
                    .coordinator
                    .sync_state_mut()
                    .try_accept_inbound_sync(peer, now)
                {
                    debug!(peer = %peer, "spammy SyncInfo; dropping");
                    return vec![];
                }
                // A non-empty `SyncInfo` that clears the per-peer lock
                // time is the protocol's liveness signal: a Scala peer
                // sends one to every connected peer at least once a
                // minute (`ErgoSyncTracker.scala:144-148`,
                // `SyncThreshold`). An empty one — a legal 4-byte frame —
                // carries no chain information, so it does not count; a
                // peer with genuinely nothing to say is also a peer we
                // have no reason to hold a slot for.
                if !sync_info.is_empty() {
                    note_progress(state, &peer, now);
                }
                let sv = state
                    .registry
                    .peers
                    .get(&peer)
                    .map(|r| r.sync_version)
                    .unwrap_or(SyncVersion::V2);
                let actions =
                    state
                        .coordinator
                        .on_sync_info(peer, sv, &sync_info, &state.store, now);
                state
                    .executor
                    .execute_all(actions, &mut state.store, &mut state.coordinator, now)
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad SyncInfo");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_INV => match message::deserialize_inv(payload) {
            Ok(inv) => {
                // `deserialize_inv` rejects an empty id list
                // (`MessageError::EmptyInv`), so a parsed Inv always
                // advertises something.
                note_progress(state, &peer, now);
                handle_inv(state, peer, inv, now)
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad Inv");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_P2P_EXTENSION => handle_extension(state, peer, payload, now),
        message::CODE_REQUEST_MODIFIER => match message::deserialize_inv(payload) {
            Ok(inv) => serve_request(state, peer, inv, None, now),
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad RequestModifier");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_MODIFIER => match message::deserialize_modifiers(payload) {
            Ok(mods) => {
                note_progress(state, &peer, now);
                handle_modifier_batch(state, peer, mods, now)
            }
            Err(e) => undelivered_modifiers(peer, &e),
        },
        message::CODE_GET_PEERS => {
            // Deliberately NOT progress: a bare `GetPeers` carries no
            // payload, so it is the cheapest frame a peer can trickle to
            // hold its slot. Serving it still costs us nothing beyond the
            // reply, and an honest peer that asks for peers is also
            // syncing with us.
            // Seed rotation from OS randomness to vary the
            // starting offset on each `Peers` reply so the same prefix
            // of our peer list isn't sent to every requester.
            let seed = rand::Rng::next_u64(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng));
            // Scala parses inbound Peers with `require(length <= 64)`
            // (BasicMessagesRepo.scala:56-58); a longer list is a parse
            // failure and earns us a permanent IP ban, so share at most
            // MAX_SHARED_PEER_SPECS.
            let spec_refs = state
                .peer_manager
                .peers_for_sharing(MAX_SHARED_PEER_SPECS, seed);
            let specs: Vec<PeerSpec> = spec_refs.into_iter().cloned().collect();
            let payload = message::serialize_peers(&specs);
            send_to_peer(state, &peer, message::CODE_PEERS, payload);
            Vec::new()
        }
        message::CODE_PEERS => match message::deserialize_peers(payload, 100) {
            Ok(peers) => {
                // Only a reply to a `GetPeers` we sent recently is taken
                // into the address pool; Scala and Rust nodes send `Peers`
                // only in answer to `GetPeers`. Anything else is dropped
                // without a penalty (a late reply is not misbehaviour).
                if !state.peer_manager.take_peers_reply_allowance(&peer, now) {
                    debug!(peer = %peer, count = peers.len(), "unsolicited Peers; ignoring");
                    return Vec::new();
                }
                // Only a `Peers` reply carrying something we could
                // actually dial is progress. An empty list is as cheap as
                // a keepalive, and so is a list of specs with no declared
                // address — `handle_peers_response` cannot add those to
                // the dial pool either.
                if peers.iter().any(|p| p.declared_address.is_some()) {
                    note_progress(state, &peer, now);
                }
                handle_peers_response(state, peer, peers)
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad Peers");
                Vec::new()
            }
        },
        message::CODE_SNAPSHOTS_INFO => match message::deserialize_snapshots_info(payload) {
            Ok(info) => {
                // Votes count only from peers we asked in this discovery
                // epoch; a SnapshotsInfo nobody asked for is dropped
                // without a penalty (a late reply is not misbehaviour).
                if !state.snapshot_bootstrap.was_queried(&peer) {
                    debug!(peer = %peer, "unsolicited SnapshotsInfo; ignoring");
                    return Vec::new();
                }
                note_progress(state, &peer, now);
                // Entries that contradict our header chain (wrong state
                // root at that height, or above a synced header tip) are
                // not votes. Entries we cannot judge yet are kept and
                // re-checked by the manifest driver each tick.
                let manifests: Vec<(i32, [u8; 32])> = info
                    .available_manifests
                    .iter()
                    .copied()
                    .filter(|(h, id)| {
                        !crate::node::sync_tick::snapshot_vote_conflicts(state, *h, id)
                    })
                    .collect();
                state.snapshot_bootstrap.on_snapshots_info(peer, &manifests);
                Vec::new()
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad SnapshotsInfo");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_GET_SNAPSHOTS_INFO => {
            match message::deserialize_get_snapshots_info(payload) {
                Ok(()) => {
                    // Deliberately NOT progress, for the same reason as
                    // `GetPeers`: the payload is empty by definition.
                    let info = ergo_p2p::types::SnapshotsInfo {
                        available_manifests: state.snapshot_state.available_manifests(),
                    };
                    match message::serialize_snapshots_info(&info) {
                        Ok(reply) => {
                            send_to_peer(state, &peer, message::CODE_SNAPSHOTS_INFO, reply);
                        }
                        Err(e) => {
                            warn!(peer = %peer, error = %e, "failed to serialize SnapshotsInfo reply");
                        }
                    }
                    Vec::new()
                }
                Err(e) => {
                    warn!(peer = %peer, error = %e, "bad GetSnapshotsInfo");
                    vec![Action::Penalize {
                        peer,
                        penalty: Penalty::Misbehavior,
                    }]
                }
            }
        }
        message::CODE_GET_MANIFEST => match message::deserialize_get_manifest(payload) {
            Ok(manifest_id) => {
                // A bootstrapping peer pulling our UTXO snapshot is doing
                // real work, even while it sends us nothing else.
                note_progress(state, &peer, now);
                // Lookup is by exact id. Mismatched id is a silent
                // drop, matching Scala `peer.handlerRef !` no-op when
                // `SnapshotsDb.get(manifestId)` returns None.
                serve_within_budget(
                    state,
                    peer,
                    message::CODE_MANIFEST,
                    |state| {
                        let bytes = state.snapshot_state.manifest_bytes(&manifest_id)?;
                        Some(message::serialize_manifest(&bytes))
                    },
                    now,
                );
                Vec::new()
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad GetManifest");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_MANIFEST => match message::deserialize_manifest(payload) {
            Ok(manifest_bytes) => {
                note_progress(state, &peer, now);
                manifest::handle_inbound_manifest(state, peer, manifest_bytes)
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad Manifest");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_UTXO_CHUNK => match note_chunk_answer(state, &peer, payload) {
            Ok(chunk_bytes) => {
                note_progress(state, &peer, now);
                utxo_chunk::handle_inbound_utxo_chunk(state, peer, chunk_bytes)
            }
            Err(message::MessageError::PayloadTooLarge(bytes)) => {
                // The size follows from the boxes in the snapshot, so it is
                // no fault of the peer that serves it.
                warn!(peer = %peer, bytes, "UtxoSnapshotChunk larger than supported; dropping");
                Vec::new()
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad UtxoSnapshotChunk");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_GET_UTXO_CHUNK => match message::deserialize_get_utxo_chunk(payload) {
            Ok(subtree_id) => {
                note_progress(state, &peer, now);
                serve_within_budget(
                    state,
                    peer,
                    message::CODE_UTXO_CHUNK,
                    |state| {
                        let bytes = state.snapshot_state.chunk_bytes(&subtree_id)?;
                        Some(message::serialize_utxo_chunk(&bytes))
                    },
                    now,
                );
                Vec::new()
            }
            Err(e) => {
                warn!(peer = %peer, error = %e, "bad GetUtxoSnapshotChunk");
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        },
        message::CODE_NIPOPOW_PROOF => {
            // An empty frame is not a proof; `handle_inbound_popow_proof`
            // will reject it, so it must not refresh the clock either.
            if !payload.is_empty() {
                note_progress(state, &peer, now);
            }
            popow::handle_inbound_popow_proof(state, peer, payload.to_vec())
        }
        message::CODE_GET_NIPOPOW_PROOF => {
            // Serve side. Scala parity (HeadersProcessor.scala:166-169): a
            // NiPoPoW-bootstrapped (sparse-mode) node has no
            // extension/interlinks data for prefix headers and so
            // cannot construct a proof — silent no-op. A Dense
            // archive node returns its cached proof if one has been
            // built (by StateStore::compute_and_cache_popow_proof_dense
            // or a future apply-time snapshot-epoch hook).
            // Scala parity (`ErgoNodeViewSynchronizer.scala:1046-1058`
            // `sendNipopowProof`): serve ONLY the canonical
            // `(P2P_NIPOPOW_PROOF_M, P2P_NIPOPOW_PROOF_K)` request with
            // no anchor id — anything else warns and drops (previously
            // we served the cached default proof to ANY request, a
            // silent wrong-proof divergence). A malformed payload is
            // peer misbehavior, as on the other request arms.
            let data = match message::deserialize_get_nipopow_proof(payload) {
                Ok(d) => d,
                Err(e) => {
                    warn!(peer = %peer, error = %e, "bad GetNipopowProof payload");
                    return vec![Action::Penalize {
                        peer,
                        penalty: Penalty::Misbehavior,
                    }];
                }
            };
            note_progress(state, &peer, now);
            if !data.p2p_servable() {
                warn!(
                    peer = %peer,
                    m = data.m,
                    k = data.k,
                    anchored = data.header_id_opt.is_some(),
                    "GetNipopowProof: params can't be served (only default m/k, unanchored)"
                );
                return Vec::new();
            }
            let is_sparse = matches!(
                state.store.chain_state_meta().header_availability,
                ergo_state::chain::HeaderAvailability::PoPowSparse { .. }
            );
            if is_sparse {
                return Vec::new();
            }
            // Within the peer's serve budget, like blocks and snapshot parts.
            serve_within_budget(
                state,
                peer,
                message::CODE_NIPOPOW_PROOF,
                |state| {
                    // Digest-backend nodes don't retain the cached dense-mode
                    // proof this route serves, and a dense node may not have
                    // computed one yet: no answer. The operator can trigger
                    // the computation via the public API.
                    let cached = match state.store.as_utxo()?.get_cached_popow_proof_bytes() {
                        Ok(cached) => cached?,
                        Err(e) => {
                            warn!(error = %e, "GetNipopowProof: cache read failed");
                            return None;
                        }
                    };
                    info!(
                        peer = %peer,
                        bytes = cached.len(),
                        "GetNipopowProof: serving cached proof"
                    );
                    // The wire frame is a length prefix, the proof and an
                    // empty padding field.
                    Some(message::serialize_nipopow_proof(&cached))
                },
                now,
            );
            Vec::new()
        }
        _ => {
            // Ignore unknown message codes (forward compatibility).
            // Deliberately NOT progress: an unknown opcode is free to
            // generate and tells us nothing about the peer's usefulness.
            Vec::new()
        }
    }
}

/// Transport has already checked the pair, frame checksum and size. The
/// ordinary inbound throttle runs before decoding even a stale control.
fn handle_extension(
    state: &mut NodeState,
    peer: PeerId,
    payload: &[u8],
    now: Instant,
) -> Vec<Action> {
    if payload.starts_with(&ergo_p2p::extensions::MEMPOOL_SYNC) {
        return crate::node::mempool_sync::handle(state, peer, payload, now);
    }
    if payload.starts_with(&ergo_p2p::extensions::HEADER_RANGES) {
        return crate::node::header_ranges::handle(state, peer, payload, now);
    }
    let invalid = || {
        vec![Action::Penalize {
            peer,
            penalty: Penalty::Misbehavior,
        }]
    };
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return Vec::new();
    };
    let ext = &mut runtime.extensions;
    let Ok(message) = ExtensionMessage::decode(payload) else {
        return invalid();
    };
    match message {
        ExtensionMessage::GetSections {
            tag,
            modifier_type,
            ids,
        } if ext.agreed.section_declines => {
            if tag <= ext.last_request {
                return Vec::new();
            }
            ext.last_request = tag;
            serve_request(
                state,
                peer,
                InvData {
                    type_id: modifier_type,
                    ids,
                },
                Some(tag),
                now,
            )
        }
        ExtensionMessage::Decline { tag, reasons } if ext.agreed.section_declines => {
            if !state.coordinator.has_section_tag(peer, tag) {
                return Vec::new();
            }
            let candidates = state.peer_manager.eligible_download_peers(now);
            state
                .coordinator
                .on_section_decline(peer, tag, &reasons, now, &candidates)
                .unwrap_or_else(|_| invalid())
        }
        ExtensionMessage::Proof(request) if ext.agreed.proofs && request.is_request() => {
            crate::node::proofs::serve(state, peer, request, now);
            Vec::new()
        }
        ExtensionMessage::GetAddrV2 { tag } if ext.agreed.addr_v2 => {
            crate::node::addr_v2::serve(state, peer, tag, now);
            Vec::new()
        }
        ExtensionMessage::AddrV2 { tag, addresses } if ext.agreed.addr_v2 => {
            crate::node::addr_v2::receive(state, peer, tag, addresses, now);
            Vec::new()
        }
        ExtensionMessage::Ping { nonce } if ext.agreed.keepalive => {
            crate::node::keepalive::ping(state, peer, nonce, now);
            Vec::new()
        }
        ExtensionMessage::Pong { nonce } if ext.agreed.keepalive => {
            crate::node::keepalive::pong(state, peer, nonce, now);
            Vec::new()
        }
        ExtensionMessage::FeeFilter { min_rate } if ext.agreed.fee_filter => {
            ext.fees.receive(min_rate, now);
            Vec::new()
        }
        ExtensionMessage::History(ranges) if ext.agreed.history_ranges => {
            crate::node::extensions::receive_history(state, peer, ranges, now);
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Both request formats spend the same lookup, serving and queue budgets.
/// Untouched positions (including an unexamined suffix) start out Busy.
fn serve_request(
    state: &mut NodeState,
    peer: PeerId,
    inv: InvData,
    tag: Option<u32>,
    now: Instant,
) -> Vec<Action> {
    let type_id = inv.type_id;
    let count = inv.ids.len();
    let mut reasons = tag
        .map(|_| vec![Some(DeclineReason::Busy); count])
        .unwrap_or_default();
    let mut replies = Vec::new();
    if state
        .serve_throttle
        .try_record_serve_work(now, count as u32)
    {
        let parts = collect_requested_modifiers(state, peer, inv, now, &mut reasons);
        for modifiers in parts {
            match message::serialize_modifiers(&ModifiersData { type_id, modifiers }) {
                Ok(payload) => {
                    state.serve_throttle.record(peer, now, payload.len() as u64);
                    replies.push(Action::SendToPeer {
                        peer,
                        code: message::CODE_MODIFIER,
                        payload,
                    });
                }
                Err(e) => warn!(type_id, error = %e, "failed to serialize Modifier"),
            }
        }
    }
    if !replies.is_empty() {
        note_progress(state, &peer, now);
    }
    // Queue the small negative first so a large hit cannot delay retry.
    // Leave a message slot for each positive. The collector reserves byte
    // headroom. Full queues and exhausted byte budgets may stay silent.
    if let Some(tag) = tag.filter(|_| reasons.iter().any(Option::is_some)) {
        let bytes = (7 + count.div_ceil(4)) as u64;
        if state.serve_throttle.remaining_bytes(peer, now) >= bytes {
            if let Some(runtime) = state.registry.peers.get(&peer) {
                if runtime.outbound_tx.slots() > replies.len()
                    && ExtensionMessage::declined(tag, &reasons)
                        .is_ok_and(|msg| runtime.outbound_tx.try_send_extension(msg).is_ok())
                {
                    state.serve_throttle.record(peer, now, bytes);
                }
            }
        }
    }
    replies
}

/// Entry bytes one `Modifier` message can carry. The encoder reserves five
/// bytes for the type and count before its per-entry accounting.
const MAX_REPLY_BYTES: u64 = message::MAX_MODIFIER_WITH_RESERVE as u64 - 5;

/// Entry bytes after which an answer goes on in another message, as in Scala's
/// `modifiersReq` (`ModifiersSpec.maxMessageSize`).
const REPLY_PART_BYTES: u64 = message::MAX_MODIFIER_WITH_RESERVE as u64 / 4 - 5;

/// Room left in a peer's outbound queue for everything but modifiers.
const QUEUE_RESERVE: usize = 1024 * 1024;

/// Send a snapshot manifest, a snapshot chunk or a NiPoPoW proof within the
/// peer's serve budget ([`ergo_p2p::throttle::SERVE_LIMITS`]), which block and
/// transaction replies share. Over budget the request stays unanswered, without a penalty: the
/// peer asks again after its timeout.
fn serve_within_budget(
    state: &mut NodeState,
    peer: PeerId,
    code: u8,
    part: impl FnOnce(&NodeState) -> Option<Result<Vec<u8>, message::MessageError>>,
    now: Instant,
) {
    if state.serve_throttle.remaining_bytes(peer, now) == 0
        || !state.serve_throttle.try_record_serve_work(now, 1)
    {
        debug!(peer = %peer, code, "serve budget spent; not answering the request");
        return;
    }
    match part(state) {
        Some(Ok(reply)) => {
            state.serve_throttle.record(peer, now, reply.len() as u64);
            send_to_peer(state, &peer, code, reply);
        }
        Some(Err(e)) => {
            warn!(peer = %peer, code, error = %e, "failed to serialize the reply");
        }
        None => {}
    }
}

/// Read the modifiers a `RequestModifier` asks for, in request order, split
/// into the messages that carry them.
///
/// Each id is looked up once even when the request repeats it, and reading
/// stops once the bytes collected reach what is left of the peer's serve
/// budget ([`ergo_p2p::throttle::SERVE_LIMITS`]) or what fits its outbound
/// queue, whichever is smaller. A queue that overflows would close the
/// connection, so a peer that asks faster than it reads gets no reply until
/// there is room, and neither does one whose budget is spent.
fn collect_requested_modifiers(
    state: &mut NodeState,
    peer: PeerId,
    inv: InvData,
    now: Instant,
    reasons: &mut [Option<DeclineReason>],
) -> Vec<Vec<([u8; 32], Vec<u8>)>> {
    let Some(kind) = ModifierTypeId::from_byte(inv.type_id) else {
        return Vec::new();
    };
    let peer_budget = state.serve_throttle.remaining_bytes(peer, now);
    let room = state
        .registry
        .outbound_room(&peer)
        .map_or(MAX_REPLY_BYTES, |room| {
            room.saturating_sub(QUEUE_RESERVE) as u64
        });
    let budget = peer_budget.min(room);
    let slots = state
        .registry
        .peers
        .get(&peer)
        .map_or(usize::MAX, |r| r.outbound_tx.slots());
    if budget == 0 || slots == 0 {
        debug!(peer = %peer, "serve budget or queue used up; not answering RequestModifier");
        return Vec::new();
    }
    let sentinel = match kind {
        ModifierTypeId::BlockTransactions
        | ModifierTypeId::ADProofs
        | ModifierTypeId::Extension => match serving_sentinel(&state.store) {
            Some(sentinel) => Some(sentinel),
            None => return Vec::new(),
        },
        _ => None,
    };
    let mut seen = std::collections::HashSet::with_capacity(inv.ids.len());
    let mut parts: Vec<Vec<([u8; 32], Vec<u8>)>> = Vec::new();
    let mut part_bytes: u64 = 0;
    let mut collected: u64 = 0;
    let mut skipped: u64 = 0;
    for (i, id) in inv.ids.into_iter().enumerate() {
        if !seen.insert(id) {
            continue;
        }
        let bytes = match kind {
            ModifierTypeId::Transaction => state
                .mempool
                .get_bytes(&Digest32::from_bytes(id))
                .map(|b| b.to_vec()),
            ModifierTypeId::Header => state.store.get_header(&id).ok().flatten(),
            ModifierTypeId::BlockTransactions
            | ModifierTypeId::ADProofs
            | ModifierTypeId::Extension => {
                match servable_section_result(&state.store, &id, sentinel.unwrap_or_default()) {
                    Ok(bytes) => Some(bytes),
                    Err(reason) => {
                        if let Some(slot) = reasons.get_mut(i) {
                            *slot = Some(reason);
                        }
                        None
                    }
                }
            }
        };
        let Some(bytes) = bytes else {
            continue;
        };
        // id + length prefix + payload, as the encoder accounts it.
        let entry = 36u64.saturating_add(bytes.len() as u64);
        if entry > MAX_REPLY_BYTES {
            // No reply can carry this one; the ids after it still can be
            // answered.
            debug!(peer = %peer, bytes = bytes.len(), "modifier too large for one reply; skipping");
            // Reading it was work, so it counts against the budget.
            state.serve_throttle.record(peer, now, entry);
            skipped = skipped.saturating_add(entry);
            if skipped >= peer_budget {
                break;
            }
            continue;
        }
        let new_part = parts.is_empty() || part_bytes + entry > REPLY_PART_BYTES;
        let cost = entry + if new_part { 5 } else { 0 };
        if (new_part && parts.len() >= slots)
            || collected + cost > budget.min(peer_budget.saturating_sub(skipped))
        {
            // The read already happened. Repeated requests that miss the
            // remaining queue space must still consume the byte budget.
            state.serve_throttle.record(peer, now, entry);
            break;
        }
        if let Some(slot) = reasons.get_mut(i) {
            *slot = None;
        }
        collected += cost;
        if new_part {
            parts.push(vec![(id, bytes)]);
            part_bytes = entry;
        } else if let Some(part) = parts.last_mut() {
            part.push((id, bytes));
            part_bytes += entry;
        }
        if collected >= budget {
            break;
        }
    }
    parts
}

/// Whether announced transactions are worth fetching now. Scala `processInv`
/// asks for them only while the node is near its header tip and the budgets
/// have room (the caller checks [`ergo_mempool::Mempool::peer_budget_spent`]).
/// Admission refuses both cases before reading the bytes, so fetching them
/// would only spend bandwidth.
pub(in crate::node) fn tx_fetch_open(state: &NodeState) -> bool {
    let chain = state.store.chain_state_meta();
    let block_gap = chain
        .best_header_height
        .saturating_sub(chain.best_full_block_height);
    state.mempool.config().enabled && block_gap <= state.mempool.config().ibd_gate_block_lag
}

/// Whether to ask `peer` for a transaction it announced: not when it is
/// pooled, reserved for private mining, or already known to fail.
fn tx_wanted_from(mempool: &ergo_mempool::Mempool, peer: PeerId, id: &[u8; 32]) -> bool {
    let tx_id = Digest32::from_bytes(*id);
    !mempool.contains(&tx_id)
        && !mempool.is_private_transaction(&tx_id)
        && !mempool.is_invalidated_from(&tx_id, peer)
}

/// Ask the next announcer for every transaction whose request timed out, was
/// cut off by a disconnect, or brought a copy that could not be taken. The
/// same checks as for a fresh announcement apply.
pub(in crate::node) fn refetch_transactions(state: &mut NodeState, now: Instant) -> Vec<Action> {
    if !tx_fetch_open(state) {
        // The queue and the remembered announcers wait until it opens.
        return Vec::new();
    }
    let mempool = &state.mempool;
    let (actions, requested) = state.coordinator.refetch_transactions(now, |peer, id| {
        if !tx_wanted_from(mempool, peer, id) {
            TxSource::Drop
        } else if mempool.peer_budget_spent(peer) {
            TxSource::Later
        } else {
            TxSource::Ask
        }
    });
    if requested > 0 {
        state.mempool_tx_requested_total = state
            .mempool_tx_requested_total
            .saturating_add(requested as u64);
        debug!(
            requested,
            "requesting unconfirmed txs from other announcers"
        );
    }
    actions
}

/// Handle a parsed `Inv` (message code 60): tx-typed advertisements are
/// filtered against the pool + rejection cache before requesting, then
/// dispatched via `request_transactions` (which does its own dedupe/cap
/// accounting); any other type routes through the coordinator's normal
/// `on_inv` + hedge-dispatch + executor path.
fn handle_inv(state: &mut NodeState, peer: PeerId, inv: InvData, now: Instant) -> Vec<Action> {
    if inv.type_id == ModifierTypeId::Transaction.as_byte() {
        if !tx_fetch_open(state) || state.mempool.peer_budget_spent(peer) {
            return Vec::new();
        }
        // Tx-typed Inv. Filter the advertised set
        // before asking the coordinator to register a
        // RequestModifier. `contains` / `is_invalidated`
        // cover the pool + rejection cache; the
        // coordinator dedups against in-flight/failed
        // state itself.
        let unknown: Vec<[u8; 32]> = inv
            .ids
            .iter()
            .filter(|id| tx_wanted_from(&state.mempool, peer, id))
            .copied()
            .collect();
        if unknown.is_empty() {
            Vec::new()
        } else {
            // P2 observability: this branch was previously
            // silent. Count only the ids ACTUALLY requested
            // (always-on, mainnet-safe aggregate via
            // `/metrics`) and emit a per-tx-batch `debug`
            // trace so an operator can see, at default `info`,
            // whether a given tx was requested at all (counter)
            // and which peer/how many (debug).
            //
            // The counter must reflect ids for which a
            // RequestModifier was truly emitted, NOT the
            // advertised `unknown.len()`: the coordinator
            // dedupes against in-flight/failed ids and applies
            // a per-peer cap, so a repeated Inv for an
            // already-in-flight id would otherwise overcount
            // "requested" with no matching RequestModifier
            // sent. `request_transactions` returns the real
            // post-dedupe/cap count alongside its actions.
            let (actions, requested) = state.coordinator.request_transactions(peer, &unknown, now);
            state.mempool_tx_requested_total = state
                .mempool_tx_requested_total
                .saturating_add(requested as u64);
            debug!(
                peer = %peer,
                requested,
                "requesting unconfirmed txs from peer",
            );
            actions
        }
    } else {
        let actions = state.coordinator.on_inv(peer, &inv, &state.store, now);
        // Hedge dispatch: after on_inv registers
        // `peer` as primary owner of the admitted
        // IDs, also send the same RequestModifier
        // to HEDGE_PEERS additional peers. Their
        // responses arrive via the late_acceptable
        // path → DeliveryAction::Accept. First
        // valid delivery wins; later arrivals are
        // Ignore (not Spam) because mark_received
        // clears late_acceptable. Slow peers become
        // harmless losers in a race for fastest
        // delivery.
        let actions = hedge_request_modifiers(state, actions, peer);
        state
            .executor
            .execute_all(actions, &mut state.store, &mut state.coordinator, now)
    }
}

/// Handle a parsed `Modifier` batch (message code 33): tx-typed modifiers
/// go through per-tx delivery-check + admission with no chain pipeline;
/// everything else (headers/sections) is id-verified, handed to the
/// coordinator one at a time, then executed as a single batch so the
/// executor's rayon pre-validate + sequential finalize can process the
/// whole batch rather than one modifier at a time. Also drives the
/// post-batch IBD-exit check, download refill, and immediate re-request
/// of more headers.
fn handle_modifier_batch(
    state: &mut NodeState,
    peer: PeerId,
    mods: ModifiersData,
    now: Instant,
) -> Vec<Action> {
    let type_id = mods.type_id;
    // Tx-typed Modifier goes through the coordinator's
    // tx delivery check only — no chain pipeline. The
    // admission path checks delivery ownership,
    // penalizes unsolicited senders, and logs accepted
    // bytes so the pipeline is observable.
    if type_id == ModifierTypeId::Transaction.as_byte() {
        let mut actions = Vec::new();
        let script_version = crate::node::tip_context::activated_script_version(state);
        let max_size = state.mempool.config().max_tx_size_bytes;
        for (mod_id, bytes) in mods.modifiers {
            use ergo_p2p::delivery::DeliveryAction as DA;
            // As for sections below, whether this peer was asked for the id is
            // settled before the bytes are read. Nor are bytes over the pool's
            // size limit read: admission refuses them for their size, whatever
            // they hold, and another peer can still deliver the id.
            let expected = matches!(
                state
                    .coordinator
                    .delivery()
                    .on_received(type_id, &mod_id, &peer),
                DA::Accept
            );
            // Verify the delivered bytes actually hash to the claimed
            // modifier_id before marking it delivered. `admit_transaction`
            // below derives its own tx_id from `bytes` and is unaffected
            // either way, but the coordinator's delivery tracker trusts
            // `mod_id` as given — a peer substituting different bytes
            // under a requested id would otherwise poison that
            // bookkeeping (ending the request for the REAL awaited tx)
            // while the substituted bytes ride through under a false
            // identity. Mirrors the `verify_section_modifier_id`
            // check already applied to section types below.
            //
            // It was this peer's one answer for the id: another announcer is
            // asked next.
            if expected
                && bytes.len() <= max_size
                && !claimed_tx_id_matches(&mod_id, &bytes, script_version)
            {
                note_refused(state, type_id, &mod_id, &peer, now);
                state.coordinator.on_transaction_outcome(
                    peer,
                    &mod_id,
                    TxDelivery::TryAnotherPeer,
                    now,
                );
                warn!(
                    peer = %peer,
                    modifier_id = %hex::encode(mod_id),
                    "Modifier tx bytes don't match claimed modifier_id; penalizing",
                );
                actions.push(Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                });
                continue;
            }
            match state
                .coordinator
                .on_transaction_received(peer, &mod_id, now)
            {
                DA::Accept => {
                    // NB: a tx delivery deliberately does NOT
                    // touch the body-only download-failure
                    // streak — only block-body sections do
                    // (see coordinator::on_modifier_received).
                    actions.extend(admit_delivered_transaction(
                        state, peer, &mod_id, &bytes, now,
                    ));
                }
                DA::Ignore => {}
                DA::RejectSpam => {
                    actions.push(Action::Penalize {
                        peer,
                        penalty: Penalty::Spam,
                    });
                }
            }
        }
        actions.extend(refetch_transactions(state, now));
        return actions;
    }
    let mut batch_actions = Vec::new();
    let mut response_count = 0u64;
    for (mod_id, data) in mods.modifiers {
        // Resolve request ownership from the outer type+id before the section
        // body is parsed.
        if matches!(type_id, 102 | 104 | 108) {
            let decision = state
                .coordinator
                .delivery()
                .on_received(type_id, &mod_id, &peer);
            if !matches!(decision, ergo_p2p::delivery::DeliveryAction::Accept) {
                // Reuse the coordinator's duplicate/spam handling so wrong-type
                // answers keep their existing penalty classification and the
                // legitimate typed request remains outstanding.
                batch_actions.extend(state.coordinator.on_modifier_received(
                    peer,
                    type_id,
                    mod_id,
                    Vec::new(),
                    now,
                ));
                continue;
            }
        }

        // Scala parity: at receive, verify the section
        // bytes actually re-hash to the claimed
        // modifier_id (`ErgoNodeViewSynchronizer
        // .parseModifiers:801-813` — penalize-and-
        // discard on `id != mod.id`). Penalize the
        // lying peer immediately rather than letting
        // bad bytes sit until apply time.
        //
        // Gated on the canonical three section types
        // (102 / 104 / 108) rather than the broader
        // `is_block_section(>= 50)` rule, because the
        // latter also matches Header (101) — which
        // has its own validation path inside
        // `coordinator::on_modifier_received` — and
        // would also wrongly route type-spoofed
        // values (e.g. 255) through this branch.
        if matches!(type_id, 102 | 104 | 108) {
            if let Err(reason) =
                ergo_sync::coordinator::verify_section_modifier_id(type_id, &mod_id, &data)
            {
                warn!(
                    peer = %peer,
                    type_id = type_id,
                    modifier_id = %hex::encode(mod_id),
                    reason = %reason,
                    "section bytes don't match modifier_id; penalizing",
                );
                note_refused(state, type_id, &mod_id, &peer, now);
                batch_actions.push(ergo_sync::coordinator::Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                });
                continue;
            }
        }
        // The transactions section id does not commit to the version marker,
        // so the right id can arrive with another block version. Admit only
        // the copy whose marker carries its header's version (Scala v6.0.8
        // `Header.isCorrespondingModifier`). A mismatch is a bad copy from
        // this peer, not a bad block: drop it and leave the request
        // outstanding so another peer supplies the section. The ordinary
        // penalty, as in Scala's v6.0.8 release (ergo 3c8339743): a node that
        // kept such a copy from an earlier version serves it honestly.
        if type_id == 102 {
            match transactions_section_version_check(state, &data) {
                SectionVersionCheck::Matches => {}
                SectionVersionCheck::Mismatch(reason) => {
                    warn!(
                        peer = %peer,
                        modifier_id = %hex::encode(mod_id),
                        reason = %reason,
                        "transactions section version does not match its header; dropping this copy",
                    );
                    note_refused(state, type_id, &mod_id, &peer, now);
                    batch_actions.push(ergo_sync::coordinator::Action::Penalize {
                        peer,
                        penalty: Penalty::Misbehavior,
                    });
                    continue;
                }
                SectionVersionCheck::HeaderUnavailable(reason) => {
                    // Sections are requested only for stored headers, so this
                    // is a race with pruning or invalidation. Scala waits for
                    // the header rather than cache an id it cannot check.
                    debug!(
                        peer = %peer,
                        modifier_id = %hex::encode(mod_id),
                        reason = %reason,
                        "transactions section header not readable; dropping this copy",
                    );
                    note_refused(state, type_id, &mod_id, &peer, now);
                    continue;
                }
            }
        }
        response_count += 1;
        batch_actions.extend(
            state
                .coordinator
                .on_modifier_received(peer, type_id, mod_id, data, now),
        );
    }
    state.sections_received_total += response_count;
    if response_count > 0 {
        state
            .coordinator
            .note_modifier_response_n(peer, response_count);
    }
    // ValidateHeader is emitted only for a delivery accepted from its requested
    // peer, after the coordinator's type and claimed-ID checks.
    let requested_headers: Vec<_> = batch_actions
        .iter()
        .filter_map(|action| match action {
            Action::ValidateHeader {
                peer: p,
                modifier_id,
                ..
            } if *p == peer => Some(*modifier_id),
            _ => None,
        })
        .collect();
    let cs_before = state.store.chain_state_meta();
    let fb_before = cs_before.best_full_block_height;

    let mut all_actions =
        state
            .executor
            .execute_all(batch_actions, &mut state.store, &mut state.coordinator, now);

    let cs_after = state.store.chain_state_meta();
    let bh = cs_after.best_header_height;
    let fb = cs_after.best_full_block_height;

    super::super::maybe_exit_ibd(&mut state.store, fb_before, fb, bh);

    // Refill downloads without waiting for the next
    // sync tick when (a) blocks were just applied —
    // the window slid forward so new pending heights
    // need requests — or (b) Sync-S2 drain trigger:
    // total in-flight has dropped below DRAIN_WATERMARK,
    // or this peer has little left to send, and the peer
    // would otherwise sit idle until then.
    if state.coordinator.sync_state().headers_chain_synced() {
        let window_advanced = fb > fb_before;
        let drain_triggered = state.executor.pipeline_needs_refill(&state.coordinator)
            || state.coordinator.delivery().is_half_idle(&peer);
        if window_advanced || drain_triggered {
            let missing = state.executor.request_missing_sections(
                &mut state.coordinator,
                &state.store,
                &state.peer_manager,
                now,
            );
            all_actions.extend(missing);
        }
    }

    // Immediately request more headers after processing a batch.
    // Without this, the next SyncInfo waits for the sync_tick timer,
    // throttling header throughput to batch_size/sync_tick.
    //
    // Step C+D: when the scheduler is enabled, this goes through the same
    // anchor path as the periodic dispatch (see
    // `send_post_header_sync_info` for why tip-tail is not sent here).
    // Scala sends only for valid requested headers. The executor forgets
    // rejected deliveries, but retains AlreadyKnown and buffered headers.
    let delivered_requested_header = requested_headers.iter().any(|id| {
        state
            .coordinator
            .delivery()
            .status(ModifierTypeId::Header.as_byte(), id)
            == ergo_p2p::delivery::ModifierStatus::Received
    });
    if delivered_requested_header {
        send_post_header_sync_info(state, peer, now, &mut all_actions);
    }

    // Log progress periodically
    if bh.is_multiple_of(500) && bh > 0 {
        let h = state.store.height();
        info!(height = h, headers = bh, "chain progress");
    }

    all_actions
}

/// `peer` answered a request with something that is not taken.
fn note_refused(state: &mut NodeState, type_id: u8, id: &[u8; 32], peer: &PeerId, now: Instant) {
    state
        .coordinator
        .delivery_mut()
        .note_answer(type_id, id, peer, now);
}

/// Outcome of comparing a delivered transactions section's version marker
/// with its stored header's version.
enum SectionVersionCheck {
    Matches,
    Mismatch(String),
    HeaderUnavailable(String),
}

/// Compare the block version a delivered BlockTransactions section carries
/// with the version byte (a header's first byte) of the header it names.
fn transactions_section_version_check(state: &NodeState, bytes: &[u8]) -> SectionVersionCheck {
    let header_id = match ergo_ser::block_transactions::read_block_transactions_preamble(bytes) {
        Ok((header_id, _)) => header_id,
        Err(error) => return SectionVersionCheck::Mismatch(format!("preamble: {error:?}")),
    };
    let header_version = match state.store.get_header(header_id.as_bytes()) {
        Ok(Some(header)) => match header.first() {
            Some(version) => *version,
            None => return SectionVersionCheck::HeaderUnavailable("empty header".into()),
        },
        Ok(None) => return SectionVersionCheck::HeaderUnavailable("header not stored".into()),
        Err(error) => return SectionVersionCheck::HeaderUnavailable(format!("{error}")),
    };
    match ergo_sync::coordinator::verify_transactions_section_version(bytes, header_version) {
        Ok(()) => SectionVersionCheck::Matches,
        Err(reason) => SectionVersionCheck::Mismatch(reason),
    }
}

/// Handle a parsed `Peers` gossip response (message code 2): each
/// advertised spec is fed to the peer manager's known-address table,
/// tallying outcomes for a single summary log (suppressed entirely when
/// every entry was a duplicate of what we already know).
fn handle_peers_response(state: &mut NodeState, peer: PeerId, peers: Vec<PeerSpec>) -> Vec<Action> {
    use ergo_p2p::peer_manager::{AddKnownOutcome, PeerOrigin};
    let total = peers.len();
    let mut added = 0usize;
    let mut upgraded = 0usize;
    let mut already_known = 0usize;
    let mut no_declared = 0usize;
    let mut malformed = 0usize;
    let mut filtered = 0usize;
    let mut dropped_pool_full = 0usize;
    let mut seen = std::collections::HashSet::new();
    for spec in peers.into_iter().take(MAX_ACCEPTED_PEER_SPECS) {
        let Some(declared) = &spec.declared_address else {
            no_declared += 1;
            continue;
        };
        // Handle both IPv4 (4 bytes) and IPv6 (16 bytes)
        // declared addresses. The previous parser used
        // `<[u8;4]>::try_from(...).unwrap_or([0;4])`,
        // silently coercing IPv6 to 0.0.0.0:port and
        // poisoning the dial pool.
        let Some(sock) = ergo_p2p::peer_manager::declared_to_socket(declared) else {
            malformed += 1;
            continue;
        };
        if !seen.insert(sock) {
            already_known += 1;
            continue;
        }
        match state
            .peer_manager
            .add_known_address(sock, PeerOrigin::Gossip)
        {
            AddKnownOutcome::Added => added += 1,
            AddKnownOutcome::UpgradedToSeed => upgraded += 1,
            AddKnownOutcome::AlreadyKnown => already_known += 1,
            AddKnownOutcome::FilteredNonRoutable => filtered += 1,
            AddKnownOutcome::DroppedPoolFull => dropped_pool_full += 1,
        }
    }
    // Suppress the log when the entire response was
    // duplicates of addresses we already know — the
    // common case during a sustained outbound deficit
    // where the dial-tick fans GetPeers every 5s and
    // peers re-emit the same address book each time.
    // Keep emitting when something actionable happened
    // (real adds, seed upgrades, malformed bytes,
    // filter rejects, pool eviction failures).
    let actionable = added + upgraded + malformed + filtered + dropped_pool_full;
    if actionable > 0 {
        debug!(
            peer = %peer,
            total = total,
            added = added,
            upgraded = upgraded,
            already_known = already_known,
            no_declared = no_declared,
            malformed = malformed,
            filtered = filtered,
            dropped_pool_full = dropped_pool_full,
            "received peer specs",
        );
    }
    Vec::new()
}

/// Most chunk answers expected of one peer; twice what is in flight at once.
const MAX_CHUNKS_ASKED: u32 = 32;

/// Note that `peer` was asked for a snapshot chunk.
pub(in crate::node) fn note_chunk_asked(state: &mut NodeState, peer: PeerId) {
    let asked = state.chunks_asked.entry(peer).or_insert(0);
    *asked = (*asked + 1).min(MAX_CHUNKS_ASKED);
}

/// Read a chunk message, which ends one chunk request to `peer`.
fn note_chunk_answer(
    state: &mut NodeState,
    peer: &PeerId,
    payload: &[u8],
) -> Result<Vec<u8>, message::MessageError> {
    if let Some(asked) = state.chunks_asked.get_mut(peer) {
        *asked -= 1;
        if *asked == 0 {
            state.chunks_asked.remove(peer);
        }
    }
    message::deserialize_utxo_chunk(payload)
}

/// How many bytes of a frame answer requests this node sent to `peer`. An id
/// that comes more than once counts the first time.
fn asked_bytes(state: &NodeState, peer: &PeerId, code: u8, payload: &[u8]) -> usize {
    match code {
        message::CODE_MODIFIER => {
            let delivery = state.coordinator.delivery();
            message::modifier_entries(payload).map_or(0, |(type_id, entries)| {
                let mut seen = HashSet::with_capacity(entries.len());
                entries
                    .iter()
                    .filter(|(id, _)| delivery.owes(type_id, id, peer) && seen.insert(*id))
                    .map(|(_, bytes)| bytes)
                    .sum()
            })
        }
        message::CODE_P2P_EXTENSION
            if crate::node::header_ranges::solicited(state, peer, payload) =>
        {
            usize::MAX
        }
        // The id of a chunk is only known once its bytes are hashed.
        message::CODE_UTXO_CHUNK if state.chunks_asked.contains_key(peer) => usize::MAX,
        _ => 0,
    }
}

/// Does `bytes` actually parse to a `Transaction` whose canonical
/// `transaction_id` equals the claimed `mod_id`? `false` on any parse
/// failure too — an unparseable payload can't be verified, so it's
/// treated the same as a mismatch (penalize, don't mark delivered). Bytes
/// after the transaction are ignored, as Scala's `parseAndProcessTransaction`
/// does; admission drops them.
///
/// Reads the bytes as admission does, and only if that does not give the id,
/// also without a version and under the newest one: a peer at another height is
/// not penalized for a transaction the active version does not read.
fn claimed_tx_id_matches(mod_id: &[u8; 32], bytes: &[u8], activated_script_version: u8) -> bool {
    use ergo_ser::transaction::{read_transaction, transaction_id, NEWEST_SCRIPT_VERSION};
    let gives_id_under = |version| {
        let mut r = ergo_primitives::reader::VlqReader::new(bytes);
        r.set_activated_script_version(version);
        read_transaction(&mut r)
            .is_ok_and(|tx| transaction_id(&tx).is_ok_and(|id| id.as_bytes() == mod_id))
    };
    gives_id_under(Some(activated_script_version))
        || gives_id_under(None)
        || (activated_script_version != NEWEST_SCRIPT_VERSION
            && gives_id_under(Some(NEWEST_SCRIPT_VERSION)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A minimal structurally-valid (zero inputs/outputs) transaction,
    /// serialized, plus its canonical id.
    fn empty_tx_bytes_and_id() -> (Vec<u8>, [u8; 32]) {
        let tx = ergo_ser::transaction::Transaction {
            inputs: vec![],
            data_inputs: vec![],
            output_candidates: vec![],
        };
        let id = *ergo_ser::transaction::transaction_id(&tx)
            .unwrap()
            .as_bytes();
        let mut w = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut w, &tx).unwrap();
        (w.result(), id)
    }

    #[test]
    fn claimed_tx_id_matches_accepts_the_real_id() {
        let (mut bytes, id) = empty_tx_bytes_and_id();
        assert!(claimed_tx_id_matches(&id, &bytes, 2));
        bytes.push(0);
        assert!(claimed_tx_id_matches(&id, &bytes, 2));
    }

    #[test]
    fn claimed_tx_id_matches_rejects_a_substituted_id() {
        let (bytes, _id) = empty_tx_bytes_and_id();
        let wrong_id = [0xAAu8; 32];
        assert!(!claimed_tx_id_matches(&wrong_id, &bytes, 2));
    }

    #[test]
    fn claimed_tx_id_matches_rejects_unparseable_bytes() {
        let garbage = vec![0xFFu8; 4];
        assert!(!claimed_tx_id_matches(&[0u8; 32], &garbage, 2));
    }

    fn block_transactions_with_count(count: u32) -> Vec<u8> {
        let mut w = ergo_primitives::writer::VlqWriter::new();
        w.put_bytes(&[0x11; 32]);
        w.put_u32(count);
        w.result()
    }

    fn modifier_payload(type_id: u8, modifier_id: [u8; 32], bytes: Vec<u8>) -> Vec<u8> {
        message::serialize_modifiers(&ModifiersData {
            type_id,
            modifiers: vec![(modifier_id, bytes)],
        })
        .unwrap()
    }

    #[test]
    fn a_transaction_without_a_request_is_refused_unread() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let (peer, other) = (([10, 0, 0, 1], 9030).into(), ([10, 0, 0, 2], 9030).into());
        let now = Instant::now();
        let (bytes, id) = empty_tx_bytes_and_id();
        let garbage = vec![0xFF; 4];
        let deliver = |state: &mut NodeState, bytes: &[u8]| {
            let payload = modifier_payload(2, id, bytes.to_vec());
            handle_message(state, peer, message::CODE_MODIFIER, &payload, now)
        };
        let is_spam = |actions: &[Action]| {
            matches!(
                actions,
                [Action::Penalize { peer: offender, penalty: Penalty::Spam }] if *offender == peer
            )
        };
        // What was sent makes no difference, whoever else was asked for the id.
        for requested_from in [None, Some(other)] {
            if let Some(owner) = requested_from {
                let asked = state
                    .coordinator
                    .delivery_mut()
                    .request(owner, 2, &[id], now);
                assert_eq!(asked, [id]);
            }
            let status = state.coordinator.delivery().status(2, &id);
            for sent in [&bytes, &garbage] {
                assert!(is_spam(&deliver(&mut state, sent)));
                assert_eq!(state.coordinator.delivery().status(2, &id), status);
            }
        }
        // Nor for an id that is settled.
        state.coordinator.delivery_mut().mark_received(2, &id);
        for sent in [&bytes, &garbage] {
            assert!(deliver(&mut state, sent).is_empty());
        }
        assert_eq!(state.mempool_peer_tx_rejected_total, 0);
    }

    #[test]
    fn block_transactions_without_a_request_skips_body_parse() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = ([10, 0, 0, 1], 9030).into();
        let modifier_id = [0xAA; 32];
        let payload = modifier_payload(102, modifier_id, block_transactions_with_count(10_000_000));

        let actions = handle_message(
            &mut state,
            peer,
            message::CODE_MODIFIER,
            &payload,
            Instant::now(),
        );

        assert!(matches!(
            actions.as_slice(),
            [Action::Penalize {
                peer: offender,
                penalty: Penalty::Spam
            }] if *offender == peer
        ));
        assert_eq!(state.sections_received_total, 0);
        assert_eq!(
            state.coordinator.delivery().status(102, &modifier_id),
            ergo_p2p::delivery::ModifierStatus::Unknown
        );
    }

    #[test]
    fn repeated_block_transactions_skips_body_parse() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = ([10, 0, 0, 1], 9030).into();
        let modifier_id = [0xAA; 32];
        state
            .coordinator
            .delivery_mut()
            .mark_received(102, &modifier_id);
        let payload = modifier_payload(102, modifier_id, block_transactions_with_count(10_000_000));

        let actions = handle_message(
            &mut state,
            peer,
            message::CODE_MODIFIER,
            &payload,
            Instant::now(),
        );

        assert!(actions.is_empty());
        assert_eq!(state.sections_received_total, 0);
    }

    #[test]
    fn wrong_type_block_transactions_keeps_the_requested_type_outstanding() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = ([10, 0, 0, 1], 9030).into();
        let modifier_id = [0xAA; 32];
        let now = Instant::now();
        assert_eq!(
            state
                .coordinator
                .delivery_mut()
                .request(peer, 2, &[modifier_id], now),
            vec![modifier_id]
        );
        let payload = modifier_payload(102, modifier_id, block_transactions_with_count(10_000_000));

        let actions = handle_message(&mut state, peer, message::CODE_MODIFIER, &payload, now);

        assert!(matches!(
            actions.as_slice(),
            [Action::Penalize {
                peer: offender,
                penalty: Penalty::Misbehavior
            }] if *offender == peer
        ));
        assert_eq!(
            state.coordinator.delivery().status(2, &modifier_id),
            ergo_p2p::delivery::ModifierStatus::Requested
        );
        assert_eq!(
            state.coordinator.delivery().status(102, &modifier_id),
            ergo_p2p::delivery::ModifierStatus::Unknown
        );
    }

    #[test]
    fn requested_block_transactions_still_reaches_body_parse() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = ([10, 0, 0, 1], 9030).into();
        let modifier_id = [0xAA; 32];
        let now = Instant::now();
        assert_eq!(
            state
                .coordinator
                .delivery_mut()
                .request(peer, 102, &[modifier_id], now),
            vec![modifier_id]
        );
        let payload = modifier_payload(102, modifier_id, block_transactions_with_count(10_000_000));

        let actions = handle_message(&mut state, peer, message::CODE_MODIFIER, &payload, now);

        assert!(matches!(
            actions.as_slice(),
            [Action::Penalize {
                peer: offender,
                penalty: Penalty::Misbehavior
            }] if *offender == peer
        ));
        assert_eq!(
            state.coordinator.delivery().status(102, &modifier_id),
            ergo_p2p::delivery::ModifierStatus::Requested
        );
    }

    #[test]
    fn requested_block_transactions_is_accepted_after_verification() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = ([10, 0, 0, 1], 9030).into();
        let now = Instant::now();
        let (tx_bytes, tx_id) = empty_tx_bytes_and_id();
        let tx = ergo_ser::transaction::read_transaction(
            &mut ergo_primitives::reader::VlqReader::new(&tx_bytes),
        )
        .unwrap();
        let header_id = [0x42; 32];
        let tx_refs: [&[u8]; 1] = [tx_id.as_slice()];
        let root = ergo_crypto::merkle::transactions_root(&tx_refs, None);
        let modifier_id = ergo_ser::modifier_id::compute_section_id(102, &header_id, &root);
        let mut section = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::block_transactions::write_block_transactions(
            &mut section,
            &ergo_ser::block_transactions::BlockTransactions {
                header_id: ergo_primitives::digest::ModifierId::from_bytes(header_id),
                transactions: vec![tx],
            },
        )
        .unwrap();
        assert_eq!(
            state
                .coordinator
                .delivery_mut()
                .request(peer, 102, &[modifier_id], now),
            vec![modifier_id]
        );
        let payload = modifier_payload(102, modifier_id, section.result());

        // Without its header the section's version cannot be checked: the
        // copy is dropped without a penalty and the request stays open.
        let actions = handle_message(&mut state, peer, message::CODE_MODIFIER, &payload, now);
        assert!(!actions
            .iter()
            .any(|action| matches!(action, Action::Penalize { .. })));
        assert_eq!(
            state.coordinator.delivery().status(102, &modifier_id),
            ergo_p2p::delivery::ModifierStatus::Requested
        );

        // The version check reads only the stored header's first byte: a
        // version-one header matches this markerless section.
        let mut header = vec![0xAA; 80];
        header[0] = 1;
        state.store.store_header(&header_id, &header).unwrap();
        let actions = handle_message(&mut state, peer, message::CODE_MODIFIER, &payload, now);

        assert!(!actions
            .iter()
            .any(|action| matches!(action, Action::Penalize { .. })));
        assert_eq!(
            state.coordinator.delivery().status(102, &modifier_id),
            ergo_p2p::delivery::ModifierStatus::Received
        );
    }

    #[test]
    fn request_modifier_obeys_aggregate_serve_work_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer = ([10, 0, 0, 1], 9030).into();
        let header_id = [0x55; 32];
        state.store.store_header(&header_id, &[0xAA; 80]).unwrap();
        let now = Instant::now();
        let request = message::serialize_inv(&InvData {
            type_id: ModifierTypeId::Header.as_byte(),
            ids: vec![header_id],
        })
        .unwrap();

        let work_batch = 400u32;
        for _ in 0..ergo_p2p::throttle::MAX_AGGREGATE_SERVE_WORK_PER_WINDOW / work_batch {
            assert!(state.serve_throttle.try_record_serve_work(now, work_batch));
        }
        let actions = handle_message(
            &mut state,
            peer,
            message::CODE_REQUEST_MODIFIER,
            &request,
            now,
        );
        assert!(actions.is_empty());

        let later = now + ergo_p2p::throttle::SERVE_LIMITS.window + Duration::from_secs(1);
        let actions = handle_message(
            &mut state,
            peer,
            message::CODE_REQUEST_MODIFIER,
            &request,
            later,
        );
        assert!(matches!(
            actions.as_slice(),
            [Action::SendToPeer {
                code: message::CODE_MODIFIER,
                ..
            }]
        ));
    }

    fn asked(state: &mut NodeState, peer: PeerId, code: u8, payload: &[u8], now: Instant) {
        let actions = handle_message(state, peer, code, payload, now);
        assert!(actions.is_empty(), "no penalty: {actions:?}");
    }

    /// A Modifiers message that says it holds none is no delivery and no
    /// misbehavior, whatever its type. One that breaks off is still malformed.
    #[test]
    fn an_empty_modifiers_message_leaves_the_request_open() {
        use ergo_p2p::delivery::ModifierStatus;
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer: PeerId = ([10, 0, 0, 1], 9030).into();
        let now = Instant::now();
        for type_id in [2u8, 101, 102, 104, 108] {
            let id = [type_id; 32];
            state
                .coordinator
                .delivery_mut()
                .request(peer, type_id, &[id], now);
            asked(&mut state, peer, message::CODE_MODIFIER, &[type_id, 0], now);
            assert_eq!(
                state.coordinator.delivery().status(type_id, &id),
                ModifierStatus::Requested
            );
            for malformed in [&[type_id][..], &[type_id, 1], &[type_id, 1, 7]] {
                let actions =
                    handle_message(&mut state, peer, message::CODE_MODIFIER, malformed, now);
                assert!(
                    matches!(
                        actions[..],
                        [Action::Penalize {
                            penalty: Penalty::Misbehavior,
                            ..
                        }]
                    ),
                    "{malformed:?}: {actions:?}"
                );
            }
        }
        assert!(undelivered_modifiers(peer, &message::MessageError::EmptyModifiers).is_empty());
    }

    #[test]
    fn an_oversized_modifier_does_not_end_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer: PeerId = ([10, 0, 0, 1], 9030).into();
        let (big, small) = ([0x55; 32], [0x56; 32]);
        state
            .store
            .store_header(&big, &vec![0xAA; message::MAX_MODIFIER_WITH_RESERVE])
            .unwrap();
        state.store.store_header(&small, &[0xAA; 80]).unwrap();
        let now = Instant::now();
        let inv = InvData {
            type_id: ModifierTypeId::Header.as_byte(),
            ids: vec![big, small],
        };
        let parts = collect_requested_modifiers(&mut state, peer, inv, now, &mut []);
        let hits: Vec<_> = parts.iter().flatten().map(|(id, _)| *id).collect();
        assert_eq!(hits, [small]);
        let left = state.serve_throttle.remaining_bytes(peer, now);
        assert!(
            left <= ergo_p2p::throttle::SERVE_LIMITS.max_bytes_per_window
                - message::MAX_MODIFIER_WITH_RESERVE as u64,
            "reading it counts against the budget"
        );
    }

    #[test]
    fn a_requested_snapshot_chunk_is_not_dropped_for_its_size() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer: PeerId = ([10, 0, 0, 1], 9030).into();
        let now = Instant::now();
        note_chunk_asked(&mut state, peer);
        state.throttle.record_admitted_over_cap(peer, now, u32::MAX);
        // However long it takes, the first answer is one we asked for.
        let late = now + Duration::from_secs(5);
        let chunk = |state: &mut NodeState| {
            let payload = message::serialize_utxo_chunk(&vec![0; 3_000_000]).unwrap();
            handle_message(state, peer, message::CODE_UTXO_CHUNK, &payload, late)
        };
        assert!(chunk(&mut state).is_empty());
        assert!(matches!(
            chunk(&mut state).as_slice(),
            [Action::Penalize { .. }]
        ));
    }

    /// Like Scala's `modifiersReq`: everything asked for, in messages of a
    /// limited size, as long as the peer keeps reading.
    #[test]
    fn a_large_answer_comes_in_parts_and_never_overflows_the_queue() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = crate::node::tests::make_state(&dir.path().join("state.redb"));
        let peer: PeerId = ([10, 0, 0, 1], 9030).into();
        let now = Instant::now();
        let (outbound_tx, mut queue) = crate::peer_loop::outbound::channel(64);
        state.registry.peers.insert(
            peer,
            crate::node::PeerRuntime {
                extensions: Default::default(),
                sync_version: SyncVersion::V2,
                outbound_tx,
            },
        );
        let ids: Vec<[u8; 32]> = (0..40u8).map(|n| [n + 1; 32]).collect();
        for id in &ids {
            state.store.store_header(id, &vec![0xAA; 600_000]).unwrap();
        }
        let request = message::serialize_inv(&InvData {
            type_id: ModifierTypeId::Header.as_byte(),
            ids: ids.clone(),
        })
        .unwrap();
        let ask = |state: &mut NodeState| {
            let replies =
                handle_message(state, peer, message::CODE_REQUEST_MODIFIER, &request, now);
            super::super::super::flush_actions(state, replies);
        };
        ask(&mut state);
        ask(&mut state);
        assert!(state.registry.peers.contains_key(&peer), "still connected");
        let mut served = Vec::new();
        while let Ok(frame) = queue.try_recv() {
            assert!(frame.payload.len() <= message::MAX_MODIFIER_WITH_RESERVE / 4);
            let part = message::deserialize_modifiers(&frame.payload).unwrap();
            served.extend(part.modifiers.into_iter().map(|(id, _)| id));
        }
        assert_eq!(served, ids[..served.len()]);
        assert!(served.len() >= 20, "{} served", served.len());
        // Once the peer has read them, the rest can be asked for.
        ask(&mut state);
        assert!(queue.try_recv().is_ok());
    }
}
