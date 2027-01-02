//! Event handlers for [`SyncCoordinator`].
//!
//! The inbound half of the sync protocol: SyncInfo and Inv
//! classification (`on_sync_info` / `on_inv` — the two halves of one
//! request/response dance, kept side by side), modifier receipt,
//! header-validated and block-applied feedback, delivery timeouts and
//! peer disconnects, plus the SyncInfo payload builders.

use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use ergo_p2p::delivery::DeliveryAction;
use ergo_p2p::message::{self, SyncInfo};
use ergo_p2p::peer::{PeerId, Penalty, SyncVersion};
use ergo_p2p::sync::PeerChainStatus;
use ergo_p2p::types::{InvData, ModifierTypeId};
use ergo_primitives::digest::blake2b256;
use ergo_ser::modifier_id::ExpectedSections;

use super::side_headers::{self, Admission};
use super::{Action, ChainView, PeerSyncSnapshot, SyncCoordinator};

/// Least time between proof-of-work checks of one peer's SyncInfo tips.
pub(super) const TIP_WORK_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Newest headers of a SyncInfo that count as announced by its sender.
const SYNC_INFO_ANNOUNCED: usize = 10;

impl SyncCoordinator {
    /// Process an incoming SyncInfo message from a peer.
    /// Returns actions to execute.
    #[tracing::instrument(skip_all, fields(peer = %peer))]
    pub fn on_sync_info(
        &mut self,
        peer: PeerId,
        sync_version: SyncVersion,
        sync_info: &SyncInfo,
        chain: &dyn ChainView,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();

        // Peer chain status — Scala `ErgoHistory.compare` /
        // `compareV1` / `compareV2`, plus cumulative-score refinement
        // when the peer tip is already in our store (Scala's
        // `// todo: check difficulty?` on the Older branch). Branch on
        // the SyncInfo variant so empty lists reach each comparator's
        // Younger rule (rather than an emptiness guard that short-
        // circuits to Unknown).
        let (peer_header_ids, peer_headers, peer_height, status) = match sync_info {
            SyncInfo::V1 { header_ids } => {
                let status = if chain.best_header_height() == 0 {
                    if header_ids.is_empty() {
                        PeerChainStatus::Equal
                    } else {
                        PeerChainStatus::Older
                    }
                } else {
                    ergo_p2p::sync::compare_sync_info_v1(
                        header_ids,
                        &chain.best_header_id(),
                        |id| chain.has_header(id),
                    )
                };
                // Common-point searches below use newest-first. V1 wire IDs
                // are canonical oldest-first, so normalize after comparison.
                let ids = header_ids.iter().rev().copied().collect();
                (ids, Vec::new(), None, status)
            }
            SyncInfo::V2 { headers } => {
                // V2 carries serialized headers (newest-first). Parsed header
                // IDs commit to canonical fields, like Header.id in Scala.
                let tip = headers.first().and_then(|bytes| {
                    let mut r = ergo_primitives::reader::VlqReader::new(bytes);
                    ergo_ser::header::read_header(&mut r).ok()
                });
                let ids: Vec<[u8; 32]> = headers
                    .iter()
                    .enumerate()
                    .map(|(index, bytes)| match &tip {
                        Some(tip) if index == 0 => parsed_header_id(tip, bytes),
                        _ => received_header_id(bytes),
                    })
                    .collect();
                let tip_height = tip
                    .filter(|tip| {
                        let valid = chain.has_header(&ids[0]) || self.tip_has_work(peer, tip, &ids[0], now);
                        if !valid {
                            debug!(
                                height = tip.height,
                                "ignoring SyncInfo height: tip header has no verified proof of work",
                            );
                        }
                        valid
                    })
                    .map(|tip| tip.height);
                let status = if ids.is_empty() {
                    // Empty SyncInfoV2: the comparator's own empty-rule is
                    // Younger (Scala parity — a peer with no headers has
                    // nothing). This guard must precede the tip-height
                    // match, or the None arm below would shadow it into
                    // Unknown for an empty-but-well-formed message.
                    PeerChainStatus::Younger
                } else {
                    let tip_id = ids.first().copied().unwrap_or([0u8; 32]);
                    let tip_score = chain.header_score_for(&tip_id);
                    match tip_height {
                        Some(h) => ergo_p2p::sync::compare_sync_info_v2(
                            ergo_p2p::sync::SyncInfoV2Compare {
                                peer_tip_id: tip_id,
                                peer_height: h,
                                peer_header_ids: &ids,
                                our_best_id: chain.best_header_id(),
                                our_best_height: chain.best_header_height(),
                                peer_tip_score: tip_score.as_deref(),
                                our_best_score: &chain.best_header_score(),
                            },
                            |id| chain.has_header(id),
                        ),
                        // Corrupt / unparseable tip bytes, or a tip header
                        // without valid proof of work, on a non-empty
                        // message: do not guess Equal/Younger/Older from
                        // tip-id heuristics.
                        None => PeerChainStatus::Unknown,
                    }
                };
                (ids, headers.clone(), tip_height, status)
            }
        };

        // Record the per-peer snapshot before dispatching actions.
        // Used by `/peers/syncInfo` projection on the snapshot
        // publisher — sourced from the same status decision the
        // action dispatch below uses, so the API surface always
        // reflects the last classification the coordinator acted
        // on. V2 provides the parsed tip-header height. For V1 (and a
        // V2 tip that is unparseable or lacks proof of work), infer height from the newest advertised ID
        // on our best chain. Keep the source of the actual observation.
        let inferred_peer_height: Option<u32> = match peer_height {
            Some(h) => Some(h),
            None => peer_header_ids
                .iter()
                .find(|id| chain.is_on_best_chain(id))
                .and_then(|id| chain.header_height_for(id)),
        };
        // Capture prior status for Scala `syncSendNeeded` before we
        // overwrite the snapshot (ErgoSyncTracker.updateStatus).
        let old_status = self
            .peer_sync
            .get(&peer)
            .map(|s| s.status)
            .unwrap_or(PeerChainStatus::Unknown);
        self.peer_sync.insert(
            peer,
            PeerSyncSnapshot {
                status,
                peer_height: inferred_peer_height,
                height_from_header: peer_height.is_some(),
                observed_at: now,
                observed_best_header_id: chain.best_header_id(),
            },
        );

        match status {
            PeerChainStatus::Younger | PeerChainStatus::Fork => {
                // Find commonPoint: newest peer header on our best chain.
                let v1 = matches!(sync_info, SyncInfo::V1 { .. });
                let common_id = peer_header_ids
                    .iter()
                    .find(|id| chain.is_on_best_chain(id) || (v1 && **id == [0; 32]))
                    .copied();
                let common_height = common_id
                    .and_then(|id| {
                        if v1 && id == [0; 32] {
                            Some(0)
                        } else {
                            chain.header_height_for(&id)
                        }
                    })
                    // A peer without headers gets ours from genesis on, in
                    // either version (`continuationIdsV1`/`V2`).
                    .or_else(|| peer_header_ids.is_empty().then_some(0));
                if let Some(common_h) = common_height {
                    // Walk forward from common_h + 1 up to MAX_INV_OBJECTS
                    // header IDs from our best chain. Mirrors Scala
                    // continuationIdsV2 + sendExtension. Returns early
                    // when chain.header_id_at_height returns
                    // AboveTip (we've reached our tip) or
                    // SparseGap (sparse-mode prefix region — we
                    // don't have the row to serve). Sparse-mode
                    // nodes shouldn't be acting as header sources
                    // (ModePeerFeature.nipopow = Some(1) advertises
                    // this), but defensively break here so we never
                    // emit an Inv claiming headers we can't
                    // actually serve.
                    const MAX_INV_OBJECTS: usize = 400;
                    let our_tip_h = chain.best_header_height();
                    let mut ids: Vec<[u8; 32]> = Vec::with_capacity(MAX_INV_OBJECTS);
                    let mut h = common_h.saturating_add(1);
                    while h <= our_tip_h && ids.len() < MAX_INV_OBJECTS {
                        match chain.header_id_at_height(h) {
                            ergo_state::chain::HeightLookup::Dense(id) => ids.push(id),
                            ergo_state::chain::HeightLookup::SparseGap
                            | ergo_state::chain::HeightLookup::AboveTip => break,
                        }
                        h = h.saturating_add(1);
                    }
                    if !ids.is_empty() {
                        let inv = ergo_p2p::types::InvData {
                            type_id: ergo_p2p::types::ModifierTypeId::Header.as_byte(),
                            ids,
                        };
                        if let Ok(payload) = message::serialize_inv(&inv) {
                            actions.push(Action::SendToPeer {
                                peer,
                                code: message::CODE_INV,
                                payload,
                            });
                        }
                    }
                }
            }
            PeerChainStatus::Older => {
                // Peer is ahead — we need headers from them.
                // V2 shortcut: find the continuation header — the first
                // header in the peer's list (newest-first) whose parent
                // we already have on our chain. This matches Scala's
                // continuationHeaderV2 logic.
                if !peer_headers.is_empty() {
                    let continuation = find_continuation_header(&peer_headers, chain);
                    if let Some(header_bytes) = continuation {
                        let modifier_id = received_header_id(&header_bytes);
                        actions.push(Action::ValidateHeader {
                            peer,
                            modifier_id,
                            header_bytes,
                        });
                    }
                }
            }
            PeerChainStatus::Equal | PeerChainStatus::Unknown | PeerChainStatus::Nonsense => {
                // Status-specific Inv/continuation is a no-op here;
                // reciprocal SyncInfo may still fire via syncSendNeeded.
            }
        }

        // The newest headers a peer reports are ones whose blocks it has or is
        // about to have.
        actions.extend(self.note_announced_headers(
            peer,
            &peer_header_ids[..peer_header_ids.len().min(SYNC_INFO_ANNOUNCED)],
            chain,
            now,
        ));

        // Reciprocal SyncInfo — Scala `syncSendNeeded` in
        // `processSyncV1`/`processSyncV2` (ErgoSyncTracker.updateStatus
        // + ErgoNodeViewSynchronizer.scala:444-447 / 490-493):
        //   (oldStatus != status) || notSyncedOrOutdated || Older || Fork
        // This path deliberately ignores MinSyncInterval: it is the
        // pull-model reply that keeps a 1–2 peer IBD pipeline fed when
        // the proactive 20 s / subset fanout would otherwise starve it.
        let sync_send_needed = old_status != status
            || self.sync_state.not_synced_or_outdated(peer, now)
            || status == PeerChainStatus::Older
            || status == PeerChainStatus::Fork;
        if sync_send_needed {
            match build_sync_info_payload(sync_version, chain) {
                Ok(our_sync) => {
                    actions.push(Action::SendToPeer {
                        peer,
                        code: message::CODE_SYNC_INFO,
                        payload: our_sync,
                    });
                    // NOTE: last_sync_sent is NOT stamped here. Action
                    // construction is not dispatch: the transport write
                    // happens in ergo-node's flush_actions, and only a
                    // successful registry send may stamp
                    // (lastSyncSentTime semantics). A serialization
                    // failure emits no action at all; a failed dispatch
                    // leaves the timestamp untouched so the next inbound
                    // SyncInfo retries the reply.
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to serialize SyncInfo; skipping send")
                }
            }
        }

        actions
    }

    /// Whether a SyncInfo V2 tip header that we do not store satisfies its own
    /// proof-of-work target. Whether that target is the right one needs the
    /// header's ancestors and is checked when the header itself is validated.
    ///
    /// A version 1 solution takes milliseconds to verify, so at most one
    /// header per peer is checked every [`TIP_WORK_CHECK_INTERVAL`]. Until
    /// then the result stands for that header, and any other is unverified.
    fn tip_has_work(
        &mut self,
        peer: PeerId,
        tip: &ergo_ser::header::Header,
        tip_id: &[u8; 32],
        now: Instant,
    ) -> bool {
        if let Some((at, checked_id, valid)) = self.tip_work_checks.get(&peer) {
            if now.saturating_duration_since(*at) < TIP_WORK_CHECK_INTERVAL {
                return *valid && checked_id == tip_id;
            }
        }
        let valid = ergo_crypto::pow::verify_pow_solution(tip).is_ok();
        self.tip_work_checks.insert(peer, (now, *tip_id, valid));
        valid
    }

    /// Process an incoming Inv message listing available modifiers.
    pub fn on_inv(
        &mut self,
        peer: PeerId,
        inv: &InvData,
        chain: &dyn ChainView,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let is_header_inv = inv.type_id == ModifierTypeId::Header.as_byte();
        if is_header_inv {
            actions.extend(self.note_announced_headers(peer, &inv.ids, chain, now));
        }

        // Mode 6 (headers-only) AND Mode 2 (mid-bootstrap): drop
        // section Invs at the perimeter. Mode 6 never wants block
        // transactions, AD proofs, or extensions. Mode 2 also wants
        // them suppressed while the UTXO-snapshot install runs —
        // otherwise the executor would try to replay blocks from
        // height 1 in parallel with the snapshot install and
        // produce conflicting state. Header Invs still flow either
        // way — the header chain must keep advancing.
        //
        // Scala parity: `ToDownloadProcessor.toDownload` returns Nil
        // for both modes; the gate flips off post-bootstrap.
        if self.should_skip_block_sections() && !is_header_inv {
            return actions;
        }

        // Only headers and the three block-section types are fetched
        // through this path (transactions have their own); any other type
        // has nothing to request.
        if !is_header_inv
            && !matches!(
                ModifierTypeId::from_byte(inv.type_id),
                Some(
                    ModifierTypeId::BlockTransactions
                        | ModifierTypeId::ADProofs
                        | ModifierTypeId::Extension
                )
            )
        {
            return actions;
        }

        if self.ignores_ad_proofs
            && !self.requires_proofs
            && inv.type_id == ModifierTypeId::ADProofs.as_byte()
        {
            return actions;
        }

        // Filter to IDs we don't already have. Headers and block sections
        // use different storage lookups. Count each rejection cause so the
        // heartbeat can show where Inv-throughput goes — without this the
        // pipeline collapses into a single "in vs out" number that hides
        // whether we're losing IDs to in-store dedup, in-flight dedup, or
        // received-set dedup. Header pipeline only — section Invs use a
        // different sizing budget and aren't the Step C+D bottleneck.
        if is_header_inv {
            self.net_stats.inv_msgs_received = self.net_stats.inv_msgs_received.saturating_add(1);
            self.net_stats.inv_ids_total = self
                .net_stats
                .inv_ids_total
                .saturating_add(inv.ids.len() as u64);
        }

        let mut filt_have: u64 = 0;
        let mut filt_inflight: u64 = 0;
        let mut filt_received: u64 = 0;
        let sentinel = self.sync_state.prune_sentinel();
        // An Inv may name an id more than once; consider each id once.
        let mut seen = std::collections::HashSet::with_capacity(inv.ids.len());
        let mut candidates: Vec<[u8; 32]> = inv
            .ids
            .iter()
            .filter(|id| seen.insert(**id))
            .filter(|id| {
                let have = if is_header_inv {
                    chain.has_header(id) || chain.is_invalid(id)
                } else {
                    chain.has_block_section(id)
                };
                if have {
                    filt_have += 1;
                }
                !have
            })
            .copied()
            .collect();
        if !is_header_inv {
            // A block section is only worth requesting when this node wants
            // the block: its header is pending, which includes a branch below
            // the applied tip that is being downloaded, or it is on the
            // best-header chain and not registered yet. Any other id names a
            // block we do not know or do not need. Sections of headers we do
            // not have yet are fetched from the header path once the header
            // arrives.
            //
            // Mode 3 Phase 3a: ids whose block is below the prune sentinel
            // are skipped (we'd evict on apply or refuse to serve later).
            // Inert when `sentinel == 0` (archive / Mode 6 / pre-eviction
            // store).
            let through = chain.section_download_limit();
            candidates.retain(|id| {
                let wanted = match self.assembly.identify_section(id) {
                    Some((_, header_id)) => {
                        self.side_headers.note_announcer(&header_id, peer);
                        true
                    }
                    None => self.register_best_chain_section(id, chain),
                };
                wanted
                    && ((sentinel == 0 && through == u32::MAX)
                        || chain
                            .get_section_height(id)
                            .is_some_and(|h| h >= sentinel && h <= through))
            });
        }
        let mut needed: Vec<[u8; 32]> = candidates
            .iter()
            .filter(|id| {
                let inflight = self.delivery.status(inv.type_id, id)
                    == ergo_p2p::delivery::ModifierStatus::Requested;
                if inflight {
                    filt_inflight += 1;
                }
                !inflight
            })
            .filter(|id| {
                let received = self.delivery.status(inv.type_id, id)
                    == ergo_p2p::delivery::ModifierStatus::Received;
                if received {
                    filt_received += 1;
                }
                !received
            })
            .filter(|id| {
                inv.type_id != ModifierTypeId::BlockTransactions.as_byte()
                    || self.section_copies.may_supply(id, &peer)
            })
            .copied()
            .collect();

        if is_header_inv {
            self.net_stats.inv_ids_already_have = self
                .net_stats
                .inv_ids_already_have
                .saturating_add(filt_have);
            self.net_stats.inv_ids_already_inflight = self
                .net_stats
                .inv_ids_already_inflight
                .saturating_add(filt_inflight);
            self.net_stats.inv_ids_already_received = self
                .net_stats
                .inv_ids_already_received
                .saturating_add(filt_received);
        }

        if !is_header_inv && !self.side_headers.is_empty() {
            let mut free = side_headers::ANNOUNCED_SLOTS
                .saturating_sub(self.side_load(now).get(&peer).copied().unwrap_or(0));
            needed.retain(|id| {
                if !self.is_side_section(id) {
                    return true;
                }
                let fits = free > 0;
                free = free.saturating_sub(1);
                fits
            });
        }

        if needed.is_empty() {
            return actions;
        }

        // A fresh Inv names these exact IDs. It is stronger evidence of
        // availability than a previous coarse range or its older anchor.
        let candidate_count = needed.len() as u64;
        let registered = self.delivery.request(peer, inv.type_id, &needed, now);
        if is_header_inv {
            let admitted = registered.len() as u64;
            self.net_stats.inv_ids_admitted =
                self.net_stats.inv_ids_admitted.saturating_add(admitted);
            // Anything that got here but DIDN'T register hit the
            // per-peer cap (MAX_IN_FLIGHT_PER_PEER) inside delivery.
            let capped = candidate_count.saturating_sub(admitted);
            self.net_stats.inv_ids_capped_per_peer = self
                .net_stats
                .inv_ids_capped_per_peer
                .saturating_add(capped);
            let entry = self.net_stats.per_peer_inv.entry(peer).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(inv.ids.len() as u64);
            entry.1 = entry.1.saturating_add(admitted);
        }
        if !registered.is_empty() {
            let request = InvData {
                type_id: inv.type_id,
                ids: registered,
            };
            match message::serialize_inv(&request) {
                Ok(payload) => {
                    actions.push(Action::SendToPeer {
                        peer,
                        code: message::CODE_REQUEST_MODIFIER,
                        payload,
                    });
                }
                Err(e) => {
                    warn!(error = %e, "failed to serialize RequestModifier");
                }
            }
        }

        actions
    }

    /// Process a received modifier (header or block section) from a peer.
    pub fn on_modifier_received(
        &mut self,
        peer: PeerId,
        type_id: u8,
        modifier_id: [u8; 32],
        data: Vec<u8>,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();

        // Check delivery ownership
        // The tracker is keyed by `(type_id, modifier_id)`: a delivery under
        // a type other than the one requested finds no request and is
        // treated as unsolicited, leaving the real request outstanding.
        let action = self.delivery.on_received(type_id, &modifier_id, &peer);
        self.delivery.note_answer(type_id, &modifier_id, &peer, now);
        match action {
            DeliveryAction::Accept => {
                // Body-only streak reset: only an accepted block-BODY section
                // clears the download-failure streak. A header or mempool-tx
                // delivery must NOT reset it, or a peer that stalls on bodies
                // could dodge degradation by riding the constant header/tx
                // flow. Classify by the REQUESTED type (what we asked this
                // peer for, read before mark_received evicts the entry) — not
                // the peer's wire-claimed type_id — symmetric with the timeout
                // side and so the class can't be spoofed. The delivering peer
                // is reset (on a late/hedge win it may differ from the
                // original owner — correct attribution).
                if type_id == ModifierTypeId::Header.as_byte()
                    && ergo_ser::header::header_id_from_bytes(&data)
                        .map_or(true, |id| id.as_bytes() != &modifier_id)
                {
                    actions.push(Action::Penalize {
                        peer,
                        penalty: Penalty::Misbehavior,
                    });
                    return actions;
                }
                if type_id == ModifierTypeId::BlockTransactions.as_byte() {
                    if !self.section_copies.may_supply(&modifier_id, &peer) {
                        // Not taken from this source now; the request to
                        // others stays.
                        self.delivery
                            .release_answered(type_id, &modifier_id, &peer, now);
                        return actions;
                    }
                    self.section_copies.note_peer_copy(modifier_id, &peer);
                }
                let delivered_body = ModifierTypeId::is_block_body_section(type_id);
                self.delivery.note_section_size(type_id, data.len());
                self.delivery.mark_received(type_id, &modifier_id);
                // Scala `lastModifierGotTime` — any accepted modifier
                // (header / body / tx) advances the connectivity clock
                // used by the NonDelivery gate in `check_timeouts`.
                // Use the caller-provided `now` so tests (and production
                // event loops) stay deterministic.
                self.last_modifier_got_time = Some(now);
                if delivered_body {
                    actions.push(Action::NoteDeliveryOutcome {
                        peer,
                        succeeded: true,
                    });
                }
            }
            DeliveryAction::Ignore => {
                return actions; // duplicate
            }
            DeliveryAction::RejectSpam
                if type_id == ModifierTypeId::BlockTransactions.as_byte()
                    && self.section_copies.is_tracked(&modifier_id) =>
            {
                // A late answer: neither taken nor penalized.
                return actions;
            }
            DeliveryAction::RejectSpam => {
                // A peer answering our request with the wrong modifier type
                // is misbehaving rather than sending unsolicited data; the
                // real request stays outstanding either way.
                let penalty =
                    if self
                        .delivery
                        .requested_under_other_type(type_id, &modifier_id, &peer)
                    {
                        Penalty::Misbehavior
                    } else {
                        Penalty::Spam
                    };
                actions.push(Action::Penalize { peer, penalty });
                return actions;
            }
        }

        if type_id == ModifierTypeId::Header.as_byte() {
            // Header received — validate it
            actions.push(Action::ValidateHeader {
                peer,
                modifier_id,
                header_bytes: data,
            });
        } else if ModifierTypeId::is_block_section(type_id) {
            // Mode 6 (headers-only) AND Mode 2 (mid-bootstrap):
            // drop section payloads even if they slip past the Inv
            // filter (peer push, race with a late-arriving request
            // from before the mode took effect). No persistence,
            // no assembly registration — the section never enters
            // the store, so the executor can't apply it.
            if self.should_skip_block_sections() {
                return actions;
            }
            // Note: receive-time bytes-hash-to-modifier_id check
            // (Scala parity, `ErgoNodeViewSynchronizer.parseModifiers`
            // line 801-813) lives at the production caller in
            // `ergo-node/src/node/messaging.rs` so coordinator tests
            // can drive the assembly flow with synthetic fixtures
            // without needing canonical wire bytes.
            actions.push(Action::PersistSection {
                modifier_id,
                section_bytes: data,
                section_type: type_id,
            });
            if let Some(header_id) = self.assembly.section_received(&modifier_id) {
                actions.push(Action::AssembleBlock { header_id });
            }
        }

        actions
    }

    /// A matched range replaces any race with an ordinary header request.
    /// Only validated headers settle the original timer. Preserve the
    /// separate sender allowance for the legacy reply still in transit.
    pub(crate) fn note_validated_range_header(&mut self, header_id: &[u8; 32], now: Instant) {
        self.delivery
            .mark_received(ModifierTypeId::Header.as_byte(), header_id);
        self.last_modifier_got_time = Some(now);
    }

    /// Called after a header has been validated and persisted.
    /// Updates sync state. Only requests block sections once header chain
    /// is synced (matches Scala's isHeadersChainSynced gate).
    ///
    /// `is_best` tells whether the header became the best header. Any other
    /// header is only taken within the bounds of `side_headers`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_header_validated(
        &mut self,
        peer: PeerId,
        header_id: [u8; 32],
        height: u32,
        header_timestamp_ms: u64,
        expected_sections: ExpectedSections,
        is_best: bool,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();

        // First-deliverer observability: record the peer whose Modifier
        // carried this just-accepted header. Recorded BEFORE the
        // headers-synced / mode gates below (which only govern section
        // requests) so every accepted header is attributable, including
        // those validated during header-only sync. The node's bounded
        // ring keeps only the FIRST deliverer per id; pure observability.
        self.first_deliverers.push((header_id, peer));

        self.sync_state.set_best_known_header(height);
        self.sync_state.check_headers_synced(header_timestamp_ms);

        // Don't track pending blocks or request sections until headers are synced.
        // Scala: toDownload() returns Nil when !isHeadersChainSynced.
        if !self.sync_state.headers_chain_synced() {
            return actions;
        }

        // Mode 6 (headers-only) AND Mode 2 (mid-bootstrap): never
        // register pending blocks or request sections via the
        // header-validated pipeline. Mode 6: never (forever).
        // Mode 2: until the snapshot install advances
        // best_full_block_height, at which point the integration
        // layer flips `bootstrap_in_progress` off and this gate
        // releases.
        // Scala parity: `ToDownloadProcessor.toDownload` returns Nil
        // when `!nodeSettings.verifyTransactions` OR when running
        // utxoBootstrap mid-bootstrap
        // (ToDownloadProcessor.scala:111,131).
        if self.should_skip_block_sections() {
            return actions;
        }

        // Mode 3 — request-side gate. Headers below the prune sentinel
        // will have their sections evicted on apply, so requesting them
        // is wasted bandwidth + peer load. This is the third of three
        // drop points; the other two are the receive-side and serve-side
        // gates in the executor + messaging layer. Inert when
        // `prune_sentinel == 0` (archive / Mode 6 / fresh
        // pre-eviction store).
        let sentinel = self.sync_state.prune_sentinel();
        if sentinel > 0 && height < sentinel {
            return actions;
        }

        // Below-tip fork downloads are registered by the executor, which
        // knows the fork point. Do not create unowned assembly entries here.
        if height <= self.sync_state.best_full_block_height() {
            return actions;
        }
        if is_best {
            self.side_headers.remove(&header_id);
            self.sync_state.add_pending_block(height, header_id);
            self.assembly
                .register_header(expected_sections.clone(), self.requires_proofs);
        } else if !self.register_side_header(peer, height, &expected_sections) {
            return actions;
        }

        // Request block sections if within download window.
        if height <= self.download_limit() {
            actions.extend(self.request_block_from(peer, &expected_sections, now));
        }

        actions
    }

    /// Highest height whose sections are requested now, as in
    /// [`blocks_to_download`](ergo_p2p::sync::SyncState::blocks_to_download).
    fn download_limit(&self) -> u32 {
        self.sync_state
            .best_full_block_height()
            .max(self.sync_state.prune_sentinel().saturating_sub(1))
            .saturating_add(self.sync_state.download_window() as u32)
    }

    /// Make a header beside the best chain pending if the bounds allow it.
    fn register_side_header(
        &mut self,
        peer: PeerId,
        height: u32,
        expected: &ExpectedSections,
    ) -> bool {
        let header_id = expected.header_id;
        if self.assembly.expected_section_ids(&header_id).is_some() {
            self.side_headers.note_announcer(&header_id, peer);
            return true;
        }
        if height > self.download_limit() {
            return false;
        }
        // The peer that delivered the header is not the only one that can have
        // announced it, and any of them may vouch for it.
        let others = self.side_headers.announced_by(&header_id);
        let admission = std::iter::once(&peer)
            .chain(&others)
            .map(|announcer| self.side_headers.admit(height, header_id, *announcer))
            .find(|admission| *admission != Admission::Refused);
        match admission {
            Some(Admission::Replaced(old)) => self.drop_pending(|id| *id == old),
            Some(_) => {}
            None => return false,
        }
        for announcer in others {
            self.side_headers.note_announcer(&header_id, announcer);
        }
        self.sync_state.add_pending_block(height, header_id);
        self.assembly
            .register_header(expected.clone(), self.requires_proofs);
        true
    }

    /// Make the blocks of a branch beside the best-header chain pending and
    /// request them like that chain's blocks. A few such branches are kept;
    /// the oldest one is dropped.
    pub(crate) fn register_chosen_branch(
        &mut self,
        blocks: Vec<(u32, ExpectedSections)>,
        chain: &dyn ChainView,
    ) {
        self.release_best_chain(chain);
        let expired = self.side_headers.begin_choice();
        self.drop_pending(|id| expired.contains(id));
        for (height, expected) in blocks {
            self.side_headers.choose(height, expected.header_id);
            self.sync_state
                .add_fork_pending_block(height, expected.header_id);
            self.assembly
                .register_header(expected, self.requires_proofs);
        }
    }

    /// Replace the set of connected peers this node dialed.
    pub fn set_dialed(&mut self, peers: &[PeerId]) {
        self.section_copies.set_dialed(peers.iter().copied());
        self.side_headers.set_dialed(peers.iter().copied());
    }

    /// Whether this node dialed `peer`.
    pub(crate) fn is_dialed(&self, peer: &PeerId) -> bool {
        self.section_copies.is_dialed(peer)
    }

    /// Drop pending blocks and everything kept about them.
    pub(crate) fn drop_pending(&mut self, mut drop: impl FnMut(&[u8; 32]) -> bool) {
        self.sync_state.retain_pending_blocks(|block| {
            let dropped = drop(&block.header_id);
            if dropped {
                self.assembly.remove(&block.header_id);
                self.side_headers.remove(&block.header_id);
            }
            !dropped
        });
    }

    /// A peer announced headers this node may already hold. A node announces
    /// the header of a block it applied, so the peer can supply the block.
    /// Make such a header pending if it is not yet.
    fn note_announced_headers(
        &mut self,
        peer: PeerId,
        ids: &[[u8; 32]],
        chain: &dyn ChainView,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if !self.sync_state.headers_chain_synced() || self.should_skip_block_sections() {
            return actions;
        }
        self.side_headers.note_announced(peer, ids);
        let through = self.download_limit().min(chain.section_download_limit());
        let lowest = self
            .sync_state
            .best_full_block_height()
            .saturating_add(1)
            .max(self.sync_state.prune_sentinel());
        for id in ids {
            if self.assembly.expected_section_ids(id).is_some() {
                self.side_headers.note_announcer(id, peer);
                continue;
            }
            let Some(height) = chain
                .header_height_for(id)
                .filter(|h| (lowest..=through).contains(h))
            else {
                continue;
            };
            let is_best = chain.is_on_best_chain(id);
            if (!is_best && !self.side_headers.has_allowance(height, &peer)) || chain.is_invalid(id)
            {
                continue;
            }
            let Some(expected) = stored_sections(chain, id) else {
                continue;
            };
            if is_best {
                self.sync_state.add_pending_block(height, *id);
                self.assembly
                    .register_header(expected.clone(), self.requires_proofs);
            } else if !self.register_side_header(peer, height, &expected) {
                continue;
            }
            actions.extend(self.request_block_from(peer, &expected, now));
        }
        actions
    }

    /// Whether `section_id` belongs to a best-chain block that is still to be
    /// applied. Its header is made pending; it is not registered yet when the
    /// best chain has just changed.
    fn register_best_chain_section(
        &mut self,
        section_id: &[u8; 32],
        chain: &dyn ChainView,
    ) -> bool {
        if !self.sync_state.headers_chain_synced() {
            return false;
        }
        let best_full = self.sync_state.best_full_block_height();
        let Some(height) = chain
            .get_section_height(section_id)
            .filter(|h| *h > best_full && *h <= self.download_limit())
        else {
            return false;
        };
        let ergo_state::chain::HeightLookup::Dense(header_id) = chain.header_id_at_height(height)
        else {
            return false;
        };
        let Some(expected) = stored_sections(chain, &header_id) else {
            return false;
        };
        if ![
            expected.transactions_id,
            expected.extension_id,
            expected.ad_proofs_id,
        ]
        .contains(section_id)
            || chain.is_invalid(&header_id)
        {
            return false;
        }
        self.sync_state.add_pending_block(height, header_id);
        self.assembly
            .register_header(expected, self.requires_proofs);
        true
    }

    /// Whether this section belongs to a pending header beside the best chain.
    pub fn is_side_section(&self, section_id: &[u8; 32]) -> bool {
        self.assembly
            .identify_section(section_id)
            .is_some_and(|(_, header_id)| self.side_headers.contains(&header_id))
    }

    /// Request every section this node needs of a pending block from the peer
    /// that announced it.
    fn request_block_from(
        &mut self,
        peer: PeerId,
        expected: &ExpectedSections,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let mut section_requests = vec![
            (
                ModifierTypeId::BlockTransactions.as_byte(),
                expected.transactions_id,
            ),
            (ModifierTypeId::Extension.as_byte(), expected.extension_id),
        ];
        // Digest-verifier (Mode 5): also request the ADProofs section, which
        // the digest block-apply path needs to verify the UTXO transition
        // (Scala ToDownloadProcessor requiredModifiersForHeader = sectionIds).
        if self.requires_proofs {
            section_requests.push((ModifierTypeId::ADProofs.as_byte(), expected.ad_proofs_id));
        }
        if self.side_headers.contains(&expected.header_id)
            && self.side_load(now).get(&peer).copied().unwrap_or(0) + section_requests.len()
                > side_headers::ANNOUNCED_SLOTS
        {
            // The next request round takes it up.
            return actions;
        }
        for (type_id, section_id) in section_requests {
            // Leave known gaps for the bucketed refill, which can choose a
            // different supplier for just this type and height.
            if self.section_coverage(&peer, type_id, &section_id) == Some(false) {
                continue;
            }
            if type_id == ModifierTypeId::BlockTransactions.as_byte()
                && !self.section_copies.may_supply(&section_id, &peer)
            {
                continue;
            }
            let registered = self.delivery.request(peer, type_id, &[section_id], now);
            if !registered.is_empty() {
                let request = InvData {
                    type_id,
                    ids: registered,
                };
                if let Ok(payload) = message::serialize_inv(&request) {
                    actions.push(Action::SendToPeer {
                        peer,
                        code: message::CODE_REQUEST_MODIFIER,
                        payload,
                    });
                }
            }
        }
        actions
    }

    /// Called after a full block has been assembled and applied to state.
    pub fn on_block_applied(&mut self, header_id: [u8; 32], height: u32) {
        self.sync_state.retain_pending_blocks(|block| {
            if block.height <= height {
                self.assembly.remove(&block.header_id);
                self.side_headers.remove(&block.header_id);
                false
            } else {
                true
            }
        });
        self.sync_state.set_best_full_block(height);
        self.assembly.remove(&header_id);
    }

    /// Drop pending downloads and assembly registrations outside the selected
    /// best-header chain after promotion or rollback.
    pub fn prune_pending_to_best_chain(&mut self, chain: &dyn ChainView) {
        self.drop_pending(|id| !chain.is_on_best_chain(id));
        self.release_best_chain(chain);
    }

    /// While messages wait to be handled, `read_to` is when the last one
    /// handled had arrived; `None` when none wait. What peers sent since then
    /// is here, so the time it waits for this node is not held against them.
    pub fn set_messages_read_to(&mut self, read_to: Option<Instant>) {
        self.messages_read_to = read_to;
    }

    /// The moment up to which every message that arrived has been handled.
    pub(super) fn read_to(&self, now: Instant) -> Instant {
        self.messages_read_to.map_or(now, |at| at.min(now))
    }

    /// Check for delivery timeouts and re-request from alternative peers.
    ///
    /// Re-check delivery timeouts and redistribute retried IDs across
    /// `eligible_peers`. All peers that just failed are excluded from the
    /// redistribution so retried IDs are spread across responsive peers
    /// using the same bucketed partitioner as `request_missing_sections_bucketed`.
    ///
    /// NonDelivery / delivery-streak failure outcomes are **conditional**
    /// on the Scala connectivity gate: only modifiers whose
    /// `request_time >= last_modifier_got_time` (nothing accepted from
    /// anywhere since the request) attract a penalty. Soft timeouts still
    /// re-request. A section of a block beside the best-header chain never
    /// does, nor one of a height where the peer may hold another block.
    pub fn check_timeouts(&mut self, now: Instant, eligible_peers: &[PeerId]) -> Vec<Action> {
        let mut actions = Vec::new();
        self.tx_sources.release_held_off(now);
        self.tx_sources.resume_deferred();
        let read_to = self.read_to(now);
        let result = self
            .delivery
            .check_timeouts_gated(read_to, self.last_modifier_got_time);

        let header_type = ModifierTypeId::Header.as_byte();
        let tx_type = ModifierTypeId::Transaction.as_byte();
        // After the timeouts, which take what is overdue.
        for (peer, ids) in self.delivery.headers_to_ask_again(now) {
            actions.extend(super::scheduling::request_message(peer, header_type, ids));
        }
        let mut all_retryable: Vec<ergo_p2p::delivery::ModifierKey> = Vec::new();
        let mut failed_peers: Vec<PeerId> = Vec::new();
        for (failed_peer, ids) in &result.retryable {
            // A timed-out MEMPOOL TRANSACTION may legitimately have left the
            // peer's mempool, so the peer is not penalized (Scala
            // checkDelivery, "no reason to penalize"). It is queued for the
            // next peer that announced it, and forgotten when there is none;
            // unlike a block modifier it is never asked of a peer that did
            // not announce it. Block sections and headers keep the
            // (conditionally) penalize + re-request path. Each timed-out
            // entry carries the type it was requested as.
            let (tx_ids, block_ids): (Vec<_>, Vec<_>) =
                ids.iter().partition(|(t, _)| *t == tx_type);
            for tx_id in &tx_ids {
                // The peer's late allowance stays: a slow answer is accepted.
                self.delivery.forget_timed_out(tx_id);
                self.tx_sources.queue_refetch(tx_id.1);
            }
            // If only txs timed out for this peer, there is nothing to
            // penalize or re-request — leave the peer untouched.
            if block_ids.is_empty() {
                continue;
            }
            // Other peers' progress makes a timeout soft. A silent peer
            // can still sit out a fresh batch when alternatives exist.
            if block_ids.iter().any(|key| {
                ModifierTypeId::is_block_body_section(key.0) && !self.is_off_chain_section(key)
            }) {
                self.delivery
                    .note_section_timeout(failed_peer, read_to, now);
            }
            // Hard vs soft: penalize only when at least one timed-out
            // block modifier is in the delivery tracker's `penalize` set
            // (request_time >= last_modifier_got_time). Soft timeouts
            // still re-request — a slow-but-working peer must not be
            // NonDelivery-penalized or delivery-streak-deprioritized
            // while the node is otherwise receiving data.
            let hard_ids: Vec<ergo_p2p::delivery::ModifierKey> = block_ids
                .iter()
                .copied()
                .filter(|key| result.penalize.contains(key) && !self.is_off_chain_section(key))
                .collect();
            if !hard_ids.is_empty() {
                actions.push(Action::Penalize {
                    peer: *failed_peer,
                    penalty: Penalty::NonDelivery,
                });
                // Body-only download-quality streak (separate from the
                // decaying score). Gated the same way as NonDelivery.
                if hard_ids
                    .iter()
                    .any(|(t, _)| ModifierTypeId::is_block_body_section(*t))
                {
                    actions.push(Action::NoteDeliveryOutcome {
                        peer: *failed_peer,
                        succeeded: false,
                    });
                }
            }
            // Same-tick re-request excludes exhausted ids — those have
            // spent their retry budget. They remain in `retryable` only
            // so this pass can still emit the final NonDelivery /
            // delivery-streak outcome. Fresh re-request happens later via
            // the normal Unknown → request_missing_sections path.
            let rerequest_ids: Vec<ergo_p2p::delivery::ModifierKey> = block_ids
                .iter()
                .copied()
                .filter(|id| !result.exhausted.contains(id))
                .collect();
            info!(
                peer = %failed_peer,
                count = block_ids.len(),
                hard = hard_ids.len(),
                rerequest = rerequest_ids.len(),
                "modifier delivery timed out, retrying with other peers"
            );
            all_retryable.extend_from_slice(&rerequest_ids);
            failed_peers.push(*failed_peer);
        }

        if !all_retryable.is_empty() {
            let non_failed: Vec<PeerId> = eligible_peers
                .iter()
                .copied()
                .filter(|p| !failed_peers.contains(p))
                .collect();
            actions.extend(self.rerequest_modifiers_bucketed(&all_retryable, &non_failed, now));
            // Without another peer a header is asked of the same one, as in
            // Scala's `checkDelivery`. It would otherwise wait for the next
            // SyncInfo of the peer.
            if non_failed.is_empty() {
                for (peer, ids) in &result.retryable {
                    let headers: Vec<_> = ids
                        .iter()
                        .copied()
                        .filter(|key| key.0 == header_type && all_retryable.contains(key))
                        .collect();
                    if eligible_peers.contains(peer) {
                        actions.extend(self.rerequest_modifiers_bucketed(&headers, &[*peer], now));
                    }
                }
            }
        }

        if !result.exhausted.is_empty() {
            warn!(
                count = result.exhausted.len(),
                max_retries = ergo_p2p::delivery::MAX_RETRIES,
                "modifier delivery retries exhausted",
            );
        }

        actions
    }

    /// Called when a peer disconnects. Cancels in-flight requests and
    /// re-requests retryable ones from alternative peers using the bucketed
    /// partitioner so the load is spread across responsive peers.
    pub fn on_peer_disconnected(
        &mut self,
        peer: &PeerId,
        now: Instant,
        eligible_peers: &[PeerId],
    ) -> Vec<Action> {
        // Drop the per-peer SyncInfo timer entry so the map stays
        // bounded by live peers. Doing it here (not in the executor)
        // keeps cleanup co-located with the rest of the coordinator's
        // peer-state teardown.
        self.sync_state.forget_peer_sync(peer);
        // Drop the per-peer chain-state snapshot too — once the peer
        // is gone its last-observed status is no longer relevant for
        // `/peers/syncInfo` (which lists current peers).
        self.peer_sync.remove(peer);
        self.forget_extensions(peer);
        self.tip_work_checks.remove(peer);
        self.tx_sources.forget_peer(peer);
        self.side_headers.forget_peer(peer);
        let mut result = self.delivery.cancel_peer(peer, now);
        // Transactions move on to another peer that announced them, as on a
        // timeout; only block modifiers are reassigned below.
        let tx_type = ModifierTypeId::Transaction.as_byte();
        for ids in [&mut result.retryable, &mut result.exhausted] {
            ids.retain(|key| {
                if key.0 == tx_type {
                    self.delivery.forget_timed_out(key);
                    self.tx_sources.queue_refetch(key.1);
                }
                key.0 != tx_type
            });
        }
        let mut actions = Vec::new();
        if !result.retryable.is_empty() {
            info!(peer = %peer, count = result.retryable.len(), "reassigning in-flight requests from disconnected peer");
            let non_failed: Vec<PeerId> = eligible_peers
                .iter()
                .copied()
                .filter(|p| p != peer)
                .collect();
            actions.extend(self.rerequest_modifiers_bucketed(&result.retryable, &non_failed, now));
        }
        if !result.exhausted.is_empty() {
            warn!(
                peer = %peer,
                count = result.exhausted.len(),
                "modifiers permanently failed: disconnect exhausted retries",
            );
        }
        actions
    }
}

/// The section ids of a stored header.
fn stored_sections(chain: &dyn ChainView, header_id: &[u8; 32]) -> Option<ExpectedSections> {
    let bytes = chain.header_bytes(header_id)?;
    let header =
        ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&bytes)).ok()?;
    Some(ExpectedSections::from_header(
        header_id,
        header.transactions_root.as_bytes(),
        header.extension_root.as_bytes(),
        header.ad_proofs_root.as_bytes(),
    ))
}

fn parsed_header_id(header: &ergo_ser::header::Header, bytes: &[u8]) -> [u8; 32] {
    ergo_ser::header::serialize_header(header)
        .map(|(_, id)| *id.as_bytes())
        .unwrap_or_else(|_| *blake2b256(bytes).as_bytes())
}

// Malformed sync-info bytes retain a stable comparison key; header validation
// rejects them before admission. Well-formed headers use Scala's parsed ID.
fn received_header_id(bytes: &[u8]) -> [u8; 32] {
    ergo_ser::header::header_id_from_bytes(bytes)
        .map(|id| *id.as_bytes())
        .unwrap_or_else(|_| *blake2b256(bytes).as_bytes())
}

/// Find the continuation header from a V2 SyncInfo.
///
/// Scala's continuationHeaderV2 (ErgoHistoryReader.scala:299) inspects only
/// the FIRST header in the peer's list and accepts it only when:
/// 1. We don't already have it
/// 2. Its parent is our current best header
///
/// This is stricter than "any known parent" — it only advances the chain
/// by exactly one header from the tip.
pub(crate) fn find_continuation_header(
    peer_headers: &[Vec<u8>],
    chain: &dyn ChainView,
) -> Option<Vec<u8>> {
    let header_bytes = peer_headers.first()?;
    if header_bytes.len() < 33 {
        return None;
    }
    // Check we don't already have this header
    let header_id = received_header_id(header_bytes);
    if chain.has_header(&header_id) {
        return None;
    }
    // Check parent is our best header (not just any known header)
    let mut parent_id = [0u8; 32];
    parent_id.copy_from_slice(&header_bytes[1..33]);
    if parent_id == chain.best_header_id() {
        Some(header_bytes.clone())
    } else {
        None
    }
}

/// Depths below our best header of the best-chain headers that SyncInfo V2
/// carries after its consecutive recent window. A peer answers from the
/// first header it shares (Scala `ErgoHistoryReader.continuationIdsV2`,
/// `commonPoint`), so a window alone leaves a node on a deeper fork with no
/// continuation. Scala's full form carries depths 0, 16, 128 and 512
/// (`FullV2SyncOffsets`); with these the deepest fork found is the same.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.8/src/main/scala/org/ergoplatform/nodeView/history/ErgoHistoryReader.scala#L408-L420>
const V2_SYNC_DEEP_OFFSETS: [u32; 4] = [64, 128, 256, 512];

/// Consecutive newest headers in SyncInfo V2: `ErgoSyncInfo.MaxHeadersAllowed`
/// (50) less the deep headers.
pub const V2_SYNC_RECENT_HEADERS: usize = 50 - V2_SYNC_DEEP_OFFSETS.len();

/// Append our best-chain headers 64, 128, 256 and 512 below the best header
/// to a SyncInfo V2 header list (newest first). Stops at the first depth the
/// chain does not reach or whose header is not stored.
pub fn append_deep_sync_headers(chain: &dyn ChainView, headers: &mut Vec<Vec<u8>>) {
    let tip = chain.best_header_height();
    for depth in V2_SYNC_DEEP_OFFSETS {
        let Some(height) = tip.checked_sub(depth).filter(|height| *height >= 1) else {
            break;
        };
        let ergo_state::chain::HeightLookup::Dense(id) = chain.header_id_at_height(height) else {
            break;
        };
        let Some(bytes) = chain.header_bytes(&id) else {
            break;
        };
        headers.push(bytes);
    }
}

/// Build a SyncInfo payload appropriate for the peer's sync version.
/// Uses ChainView to get actual recent headers from our best chain.
pub fn build_sync_info_payload(
    version: SyncVersion,
    chain: &dyn ChainView,
) -> Result<Vec<u8>, message::MessageError> {
    match version {
        SyncVersion::V2 => {
            let mut headers = chain.recent_header_bytes(V2_SYNC_RECENT_HEADERS);
            append_deep_sync_headers(chain, &mut headers);
            message::serialize_sync_info(&SyncInfo::V2 { headers })
        }
        SyncVersion::V1 => {
            let mut ids = chain.recent_header_ids(1000);
            ids.reverse(); // Scala syncInfoV1 is oldest-first, tip last.
            if ids
                .first()
                .is_some_and(|id| chain.header_height_for(id) == Some(1))
            {
                ids.insert(0, [0; 32]); // MaxBlockIds + one pregenesis sentinel.
            }
            message::serialize_sync_info(&SyncInfo::V1 { header_ids: ids })
        }
    }
}
