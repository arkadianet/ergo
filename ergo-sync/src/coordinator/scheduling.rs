//! Download scheduling for [`SyncCoordinator`].
//!
//! The outbound half of block-section sync: single-peer and bucketed
//! multi-peer missing-section requests (`request_missing_sections` /
//! `request_missing_sections_bucketed` — the latter's invariants are
//! documented as preserved from the former, kept adjacent per the
//! split map), head-of-line hedging, bucketed re-requests, header
//! parent-walk requests, and the IBD / caught-up-to-peers latches.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use tracing::debug;

use ergo_p2p::delivery::{ModifierStatus, DELIVERY_TIMEOUT};
use ergo_p2p::message;
use ergo_p2p::peer::PeerId;
use ergo_p2p::sync::PeerChainStatus;
use ergo_p2p::types::{InvData, ModifierTypeId};

use super::side_headers::{ANNOUNCED_SLOTS, UNANNOUNCED_SLOTS};
use super::{Action, ChainView, SyncCoordinator};

/// Minimum number of distinct peers that must report our exact tip
/// (`PeerChainStatus::Equal`, a header-id match in V2) before the
/// "caught up to peers" fallback flips the headers-synced latch. Requiring
/// more than one guards against a single stale or lying peer triggering the
/// flip. See [`SyncCoordinator::try_mark_caught_up_to_peers`].
const MIN_CAUGHT_UP_EQUAL_PEERS: usize = 2;

/// How recent a per-peer SyncInfo observation must be to count toward the
/// "caught up to peers" decision. Active peers refresh their entry on every
/// SyncInfo exchange, so a stale (silent) peer's `Equal`/`Older` status ages
/// out of the decision after this window instead of latching forever.
const CAUGHT_UP_PEER_FRESHNESS: Duration = Duration::from_secs(30);

/// The message that asks `peer` for `ids`, unless there are none.
pub(super) fn request_message(peer: PeerId, type_id: u8, ids: Vec<[u8; 32]>) -> Option<Action> {
    if ids.is_empty() {
        return None;
    }
    let payload = message::serialize_inv(&InvData { type_id, ids }).ok()?;
    Some(Action::SendToPeer {
        peer,
        code: message::CODE_REQUEST_MODIFIER,
        payload,
    })
}

impl SyncCoordinator {
    /// Level-triggered "caught up to peers" fallback for the headers-synced
    /// latch. **Deliberate, consensus-safe divergence from Scala** (whose
    /// latch — like ours in `SyncState::check_headers_synced` — flips ONLY
    /// on the edge of validating a header fresh per `header.isNew`).
    ///
    /// On an idle / stale tip (e.g. a quiet testnet synced from genesis) the
    /// chain tip header is older than `block_interval * header_chain_diff`, so
    /// the freshness edge never fires and block download never starts — the
    /// node sits at header-tip applying zero blocks. This fallback flips the
    /// latch when we have demonstrably caught up to the network instead:
    ///   * at least `MIN_CAUGHT_UP_EQUAL_PEERS` distinct peers report our
    ///     exact CURRENT tip (`Equal` whose `observed_best_header_id` equals
    ///     `current_best_header_id` — a header-id match under V2, not a bare
    ///     height compare, so forks/cumulative-difficulty ambiguity can't fake
    ///     it, and a stale `Equal` from before a tip advance/reorg doesn't
    ///     count), observed within `CAUGHT_UP_PEER_FRESHNESS`, AND
    ///   * those `Equal` peers are a strict MAJORITY of all peers heard from
    ///     within that window.
    ///
    /// The majority test counts every non-`Equal` fresh peer against the flip,
    /// not just `Older`. V2 classification is lossy: a non-overlapping/forked/
    /// garbage SyncInfo defaults to `Older`, while a peer slightly ahead with
    /// an overlapping `[H+1, H, …]` SyncInfo is recorded as `Younger` — so
    /// neither status alone reliably means "ahead." Requiring `Equal` to be the
    /// majority (a) tolerates a minority of noisy/lying peers — fixing the
    /// single-peer DoS where one peer could veto forever — and (b) still defers
    /// the flip whenever most peers are NOT confirming our tip (real mid-IBD,
    /// whether they read as `Older` or overlapping-`Younger`). On the idle
    /// stall this fix targets, every peer sits at the same tip → all `Equal` →
    /// trivially a majority.
    ///
    /// Only block *download timing* is affected — every block is still fully
    /// validated, so a premature flip can at worst download valid blocks we
    /// already hold headers for. Returns `true` iff it flipped the latch this
    /// call (so the caller logs once). No-op once already synced.
    pub fn try_mark_caught_up_to_peers(
        &mut self,
        now: Instant,
        current_best_header_id: [u8; 32],
    ) -> bool {
        if self.sync_state.headers_chain_synced() {
            return false;
        }
        // Headers-only (Mode 6) and mid-bootstrap (Mode 2) deliberately
        // suppress block-section download. The fallback exists only to START
        // that download, so it must not open the latch for them — otherwise
        // the gated pipeline would register pending blocks and request
        // sections those modes are required to withhold. The latch reopens
        // naturally once bootstrap completes (`bootstrap_in_progress` clears).
        if self.should_skip_block_sections() {
            return false;
        }
        let mut fresh_equal = 0usize;
        let mut fresh_total = 0usize;
        for snap in self.peer_sync.values() {
            if now.duration_since(snap.observed_at) > CAUGHT_UP_PEER_FRESHNESS {
                continue;
            }
            fresh_total += 1;
            // Only an `Equal` observed against our CURRENT tip confirms it. A
            // stale `Equal` (our tip advanced/reorged since) still counts in
            // the denominator — a non-confirming vote — so it makes the
            // majority harder to reach, never easier.
            if snap.status == PeerChainStatus::Equal
                && snap.observed_best_header_id == current_best_header_id
            {
                fresh_equal += 1;
            }
        }
        if fresh_equal >= MIN_CAUGHT_UP_EQUAL_PEERS && 2 * fresh_equal > fresh_total {
            self.sync_state.mark_headers_chain_synced();
            true
        } else {
            false
        }
    }

    /// Request sections for all pending blocks that are missing from the store.
    ///
    /// Covers the best-header chain and a branch chosen for download, not the
    /// other pending headers.
    ///
    /// Used after restart (via recover_coordinator) or when the download
    /// window advances. For each pending block within the window, checks
    /// if its required sections are already delivered or in-flight; if not,
    /// requests them from an available peer.
    pub fn request_missing_sections(
        &mut self,
        chain: &dyn ChainView,
        now: Instant,
        select_peer: impl Fn(u8) -> Option<PeerId>,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        // Mode 6 / Mode 2 defense-in-depth (see
        // `request_missing_sections_bucketed`).
        if self.should_skip_block_sections() {
            return actions;
        }
        let blocks_to_download = self.sync_state.blocks_to_download();
        let through = chain.section_download_limit();

        // Collect section IDs by type, then send batched RequestModifier messages.
        // Sending one message per type (up to 400 IDs) instead of one per section
        // reduces P2P overhead and avoids overwhelming the peer.
        let mut tx_ids: Vec<[u8; 32]> = Vec::new();
        let mut ext_ids: Vec<[u8; 32]> = Vec::new();
        // ADProofs bucket: consumed by digest-verifier (Mode 5) replay
        // AND by UTXO shipped-section verification (issue #264); empty
        // for Mode 6 / when requires_proofs is off.
        let mut ad_proofs_ids: Vec<[u8; 32]> = Vec::new();

        for pending in blocks_to_download {
            if pending.height > through {
                continue;
            }
            if self.side_headers.contains(&pending.header_id) {
                continue;
            }
            let section_ids = match self.assembly.expected_section_ids(&pending.header_id) {
                Some(ids) => ids,
                None => continue,
            };

            for (type_id, section_id) in section_ids {
                // Skip sections already inflight or received. Permanently
                // `Failed` sections (3 retries exhausted) ARE re-included
                // here and re-requested below via `request_force`, which
                // clears the failed entry before re-registering. Without
                // this revival path, a single section that all 3
                // randomly-chosen peers happen to be slow on becomes
                // permanently abandoned, and since block-apply is
                // sequential, that one abandoned section halts the entire
                // post-snapshot catch-up. Surfaced by Mode 2 part 2
                // live-test where the 7.6k-block post-install gap never
                // closed.
                let status = self.delivery.status(type_id, &section_id);
                if matches!(
                    status,
                    ergo_p2p::delivery::ModifierStatus::Requested
                        | ergo_p2p::delivery::ModifierStatus::Received
                ) {
                    continue;
                }
                if chain.has_block_section(&section_id) {
                    continue;
                }
                // Mode 3 request-side gate. Skip sections whose
                // parent header is below the prune sentinel —
                // we'd evict them on apply and the serve side
                // would refuse them anyway. Fail-CLOSED on
                // `None`: when the sentinel is active the boot
                // backfill gate makes SECTION_HEIGHT_INDEX
                // complete, so an unknown id is orphan or
                // attacker. Inert when
                // sync_state.prune_sentinel() == 0 (archive /
                // Mode 6 / pre-eviction store).
                let sentinel = self.sync_state.prune_sentinel();
                if sentinel > 0 {
                    match chain.get_section_height(&section_id) {
                        Some(h) if h >= sentinel => {}
                        Some(_) | None => continue,
                    }
                }
                if type_id == ModifierTypeId::BlockTransactions.as_byte() {
                    tx_ids.push(section_id);
                } else if type_id == ModifierTypeId::Extension.as_byte() {
                    ext_ids.push(section_id);
                } else if self.requires_proofs && type_id == ModifierTypeId::ADProofs.as_byte() {
                    ad_proofs_ids.push(section_id);
                }
            }
        }

        // Send batched requests — one message per type, up to 400 IDs each.
        // This matches how the Scala node batches RequestModifier.
        let mut buckets: Vec<(u8, &Vec<[u8; 32]>)> = vec![
            (ModifierTypeId::BlockTransactions.as_byte(), &tx_ids),
            (ModifierTypeId::Extension.as_byte(), &ext_ids),
        ];
        if self.requires_proofs {
            buckets.push((ModifierTypeId::ADProofs.as_byte(), &ad_proofs_ids));
        }
        for (type_id, ids) in buckets {
            if ids.is_empty() {
                continue;
            }
            if let Some(peer) = select_peer(type_id) {
                let ids: Vec<[u8; 32]> = ids
                    .iter()
                    .copied()
                    .filter(|id| {
                        type_id != ModifierTypeId::BlockTransactions.as_byte()
                            || self.section_copies.may_supply(id, &peer)
                    })
                    .collect();
                // `request_force` allows previously-Failed IDs to be
                // re-requested (it clears the failed entry on revive).
                // Healthy Unknown IDs behave identically to a regular
                // `request` call.
                let registered = self.delivery.request_allow_failed(peer, type_id, &ids, now);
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
        }

        actions
    }

    /// Register old sections again after a local read failed. Leave
    /// outstanding requests alone and use the normal response checks.
    pub(crate) fn request_repair(
        &mut self,
        peer: PeerId,
        sections: &[(u8, [u8; 32])],
        now: Instant,
    ) -> Vec<Action> {
        if self.should_skip_block_sections() {
            return Vec::new();
        }
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for &(kind, id) in sections.iter().take(32) {
            if ModifierTypeId::is_block_body_section(kind) {
                self.delivery.forget_received(kind, &id);
                groups.entry(kind).or_default().push(id);
            }
        }
        let mut actions = Vec::new();
        for (type_id, wanted) in groups {
            let ids = self
                .delivery
                .request_allow_failed(peer, type_id, &wanted, now);
            if !ids.is_empty() {
                if let Ok(payload) = message::serialize_inv(&InvData { type_id, ids }) {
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

    /// Request the missing sections of all pending blocks from `peers`.
    ///
    /// The blocks of the best-header chain come first and get every free
    /// slot. Other pending headers are asked for within a small share of each
    /// peer's slots, so they cannot delay the best chain, however many there
    /// are.
    pub fn request_missing_sections_bucketed(
        &mut self,
        chain: &dyn ChainView,
        now: Instant,
        peers: &[PeerId],
    ) -> Vec<Action> {
        self.release_best_chain(chain);
        let mut actions = self.request_selected_sections(chain, now, peers);
        actions.extend(self.request_side_sections(chain, now, peers));
        actions
    }

    /// Stop bounding pending headers that are on the best-header chain now.
    pub(super) fn release_best_chain(&mut self, chain: &dyn ChainView) {
        for height in self.side_headers.heights() {
            if let ergo_state::chain::HeightLookup::Dense(id) = chain.header_id_at_height(height) {
                self.side_headers.remove(&id);
            }
        }
    }

    /// Whether `key` is a block section that a peer may lack: its
    /// header is pending beside the best-header chain or no longer pending, or
    /// the peer may hold another block of that height. That is so at and below
    /// the applied tip, and at the newest height when it has several headers.
    pub(super) fn is_off_chain_section(&self, key: &ergo_p2p::delivery::ModifierKey) -> bool {
        if !ModifierTypeId::is_block_body_section(key.0) {
            return false;
        }
        let Some((_, header_id)) = self.assembly.identify_section(&key.1) else {
            return true;
        };
        self.side_headers.is_off_chain(&header_id)
            || self
                .sync_state
                .pending_blocks_iter()
                .find(|b| b.header_id == header_id)
                .is_some_and(|b| {
                    b.height <= self.sync_state.best_full_block_height()
                        || (b.height == self.sync_state.best_known_header_height()
                            && self.side_headers.any_at(b.height))
                })
    }

    /// Sections of side headers in flight, by the peer they were asked of.
    pub(super) fn side_load(&self, now: Instant) -> HashMap<PeerId, usize> {
        let mut load = HashMap::new();
        for header_id in self.side_headers.ids() {
            for (type_id, id) in self
                .assembly
                .expected_section_ids(&header_id)
                .unwrap_or_default()
            {
                if let Some((_, peer)) = self.delivery.inflight_age(type_id, &id, now) {
                    *load.entry(peer).or_insert(0) += 1;
                }
            }
        }
        load
    }

    /// Request sections of pending headers beside the best chain.
    ///
    /// The peers that announced a header are asked first. Others are asked at
    /// most once in a while and use fewer slots, because a peer that did not
    /// announce the block may well not have it.
    fn request_side_sections(
        &mut self,
        chain: &dyn ChainView,
        now: Instant,
        peers: &[PeerId],
    ) -> Vec<Action> {
        if self.side_headers.is_empty() || self.should_skip_block_sections() || peers.is_empty() {
            return Vec::new();
        }
        /// Sections per round that all peers are considered for.
        const MAX_SEARCHES: usize = 64;
        let mut searches = 0;
        let mut load = self.side_load(now);
        let mut wanted: BTreeMap<(PeerId, u8), Vec<[u8; 32]>> = BTreeMap::new();
        let mut actions = Vec::new();
        let tx_type = ModifierTypeId::BlockTransactions.as_byte();
        let sentinel = self.sync_state.prune_sentinel();
        let limit = self
            .sync_state
            .blocks_to_download()
            .last()
            .map_or(0, |b| b.height)
            .min(chain.section_download_limit());
        let headers: Vec<[u8; 32]> = self
            .sync_state
            .pending_blocks_iter()
            .take_while(|b| b.height <= limit)
            .filter(|b| b.height >= sentinel && self.side_headers.contains(&b.header_id))
            .map(|b| b.header_id)
            .collect();
        for header_id in headers {
            let announcers: Vec<PeerId> = self
                .side_headers
                .announcers(&header_id)
                .iter()
                .copied()
                .filter(|p| peers.contains(p))
                .collect();
            for (type_id, id) in self
                .assembly
                .expected_section_ids(&header_id)
                .unwrap_or_default()
            {
                if type_id == ModifierTypeId::ADProofs.as_byte() && !self.requires_proofs {
                    continue;
                }
                if matches!(
                    self.delivery.status(type_id, &id),
                    ModifierStatus::Requested | ModifierStatus::Received
                ) || self.delivery.decline_backoff(type_id, &id, now)
                    || chain.has_block_section(&id)
                {
                    continue;
                }
                if type_id == tx_type && self.section_copies.is_tracked(&id) {
                    // The block was next to apply; see `section_copies`.
                    actions.extend(self.request_scarce_sections(
                        type_id,
                        &mut vec![id],
                        peers,
                        now,
                    ));
                    continue;
                }
                let has_slot = |peer: &PeerId, slots: usize| {
                    load.get(peer).copied().unwrap_or(0) < slots
                        && self.delivery.may_ask(type_id, &id, peer)
                };
                let asked = |peer: &PeerId| self.delivery.asked_recently(type_id, &id, peer);
                let by_load = |peer: &PeerId| load.get(peer).copied().unwrap_or(0);
                let announcer = |again: bool| {
                    announcers
                        .iter()
                        .copied()
                        .filter(|p| asked(p) == again && has_slot(p, ANNOUNCED_SLOTS))
                        .min_by_key(by_load)
                };
                let mut chosen = announcer(false);
                if chosen.is_none() && searches < MAX_SEARCHES {
                    searches += 1;
                    chosen = peers
                        .iter()
                        .copied()
                        .filter(|p| has_slot(p, UNANNOUNCED_SLOTS) && !asked(p))
                        .min_by_key(by_load);
                }
                let Some(peer) = chosen.or_else(|| announcer(true)) else {
                    continue;
                };
                if self
                    .delivery
                    .request_allow_failed(peer, type_id, &[id], now)
                    .is_empty()
                {
                    continue;
                }
                *load.entry(peer).or_insert(0) += 1;
                wanted.entry((peer, type_id)).or_default().push(id);
            }
        }
        for ((peer, type_id), ids) in wanted {
            self.delivery.note_one_message(type_id, &ids, &peer);
            actions.extend(request_message(peer, type_id, ids));
        }
        actions
    }

    /// Bucketed multi-peer variant of `request_missing_sections`.
    ///
    /// Ports Scala's `requestDownload` + `ElementPartitioner.distribute`,
    /// with two Rust-native adjustments documented inline below:
    ///   * Step 2.5 balances section types against actual per-peer
    ///     in-flight capacity instead of a static cap.
    ///   * Step 3 keeps Scala's 12/peer/round only when 3+ peers are
    ///     available; for 1–2 peers it derives `max_per_bucket` from the
    ///     balanced per-type budget so IBD doesn't stall waiting for
    ///     small Scala buckets to drain.
    ///
    /// Collects pending-section demand, groups by modifier type, then
    /// partitions across `peers` via `partition::distribute` and emits
    /// one `SendToPeer(RequestModifier)` per non-empty bucket.
    ///
    /// Caller responsibilities:
    /// - `peers` is pre-sorted (typically by `PeerManager::eligible_download_peers`).
    ///   Sort order determines bucket assignment; the `download_round`
    ///   counter advances each call so the first peer in the sorted
    ///   list isn't permanently the first assignee.
    /// - Empty `peers` is safe (no-op).
    ///
    /// Preserves these invariants from `request_missing_sections`:
    /// - Only pending sections whose tracker status is `Unknown` and
    ///   whose modifier is not in the store are requested.
    /// - Per-peer capacity (`MAX_IN_FLIGHT_PER_PEER` and the peer's own
    ///   window, `DeliveryTracker::section_room`): if
    ///   `delivery.request` registers fewer IDs than the bucket
    ///   contains, only the registered IDs reach the wire. Truncated
    ///   IDs return to `Unknown` and will be picked up by a later
    ///   call (possibly against a different peer via rotation).
    ///
    /// Emitted-action shape (deterministic, oracle-testable):
    /// - Buckets iterate in (type_id asc, peer_index asc) order where
    ///   `peer_index` is the rotated position in `peers`.
    /// - Empty buckets (type with no pending, or peer whose
    ///   `delivery.request` returned empty) are omitted.
    fn request_selected_sections(
        &mut self,
        chain: &dyn ChainView,
        now: Instant,
        peers: &[PeerId],
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        // Mode 6 (headers-only) / Mode 2 (mid-bootstrap) defense-in-depth:
        // never request block sections while section download is suppressed,
        // regardless of how the headers-synced latch got set.
        if self.should_skip_block_sections() {
            return actions;
        }
        if peers.is_empty() {
            return actions;
        }

        // Step 1: collect pending demand grouped by type (filtered by
        // delivery status and store presence). Reuse the same gate as
        // the old method; keeping the two consistent simplifies
        // migration and lets parity tests compare outputs.
        //
        // Nothing beyond what the peers have room for is collected: most
        // rounds follow a delivery and ask for a few sections.
        let room = |type_id: ModifierTypeId| -> usize {
            peers
                .iter()
                .map(|p| self.delivery.section_room(p, type_id.as_byte()))
                .sum()
        };
        let tx_room = room(ModifierTypeId::BlockTransactions);
        let ext_room = room(ModifierTypeId::Extension);
        let ad_proofs_room = if self.requires_proofs {
            room(ModifierTypeId::ADProofs)
        } else {
            0
        };
        if tx_room + ext_room + ad_proofs_room == 0 {
            return actions;
        }
        let blocks_to_download = self.sync_state.blocks_to_download();
        let through = chain.section_download_limit();
        let mut tx_ids: Vec<[u8; 32]> = Vec::new();
        let mut ext_ids: Vec<[u8; 32]> = Vec::new();
        // Digest-verifier (Mode 5) only; empty and unused for a UTXO node.
        let mut ad_proofs_ids: Vec<[u8; 32]> = Vec::new();
        for pending in blocks_to_download {
            if pending.height > through {
                continue;
            }
            if tx_ids.len() >= tx_room
                && ext_ids.len() >= ext_room
                && ad_proofs_ids.len() >= ad_proofs_room
            {
                break;
            }
            if self.side_headers.contains(&pending.header_id) {
                continue;
            }
            let section_ids = match self.assembly.expected_section_ids(&pending.header_id) {
                Some(ids) => ids,
                None => continue,
            };
            for (type_id, section_id) in section_ids {
                // Same revival path as `request_missing_sections`: include
                // permanently-Failed IDs so they get re-requested via
                // `request_force` below. Without this the sequential
                // apply pipeline stalls on the first 3-times-unlucky
                // section.
                let status = self.delivery.status(type_id, &section_id);
                if matches!(
                    status,
                    ergo_p2p::delivery::ModifierStatus::Requested
                        | ergo_p2p::delivery::ModifierStatus::Received
                ) {
                    continue;
                }
                if self.delivery.decline_backoff(type_id, &section_id, now)
                    || chain.has_block_section(&section_id)
                {
                    continue;
                }
                // Mode 3 request-side gate (matches the
                // `request_missing_sections` path). Sub-sentinel
                // sections would just be evicted on apply and
                // refused on serve. Fail-CLOSED on `None` —
                // unindexed sections in sentinel-active mode
                // are orphan / attacker IDs.
                let sentinel = self.sync_state.prune_sentinel();
                if sentinel > 0 {
                    match chain.get_section_height(&section_id) {
                        Some(h) if h >= sentinel => {}
                        Some(_) | None => continue,
                    }
                }
                if type_id == ModifierTypeId::BlockTransactions.as_byte() {
                    tx_ids.push(section_id);
                } else if type_id == ModifierTypeId::Extension.as_byte() {
                    ext_ids.push(section_id);
                } else if self.requires_proofs && type_id == ModifierTypeId::ADProofs.as_byte() {
                    ad_proofs_ids.push(section_id);
                }
            }
        }

        for (type_id, ids) in [
            (ModifierTypeId::BlockTransactions, &mut tx_ids),
            (ModifierTypeId::Extension, &mut ext_ids),
            (ModifierTypeId::ADProofs, &mut ad_proofs_ids),
        ] {
            actions.extend(self.request_scarce_sections(type_id.as_byte(), ids, peers, now));
        }

        if tx_ids.is_empty() && ext_ids.is_empty() && ad_proofs_ids.is_empty() {
            return actions;
        }

        // Step 2: filter to peers with in-flight capacity. A peer near
        // its `MAX_IN_FLIGHT_PER_PEER` cap contributes no usable bucket
        // anyway, and letting `distribute` assign it a bucket strands
        // the earliest IDs under it.
        let mut capacity_filtered: Vec<PeerId> = peers
            .iter()
            .copied()
            .filter(|p| self.delivery.peer_has_capacity(p))
            .collect();
        if capacity_filtered.is_empty() {
            return actions;
        }
        // Only bulk refills pause. Scarce sections above still have every
        // possible source, and a lone peer or an all-quiet set can make
        // progress. Leave busy peers' windows to drain as usual.
        if capacity_filtered.len() > 1
            && capacity_filtered
                .iter()
                .any(|p| !self.delivery.sections_paused(p, now))
        {
            capacity_filtered.retain(|p| !self.delivery.sections_paused(p, now));
        }

        // Step 2.5: balance section types against each peer's
        // *actual* remaining in-flight capacity. Sum free slots across
        // peers, divide by the number of section types with actual
        // demand, and use `div_ceil` so:
        //   * tiny budgets (1 free slot) still emit a request,
        //   * one-sided demand (only tx or only ext) gets the full
        //     budget rather than half.
        const MAX_INV_OBJECTS: usize = 400;
        let total_available_slots: usize = capacity_filtered
            .iter()
            .map(|p| self.delivery.available_slots(p))
            .sum();
        let types_with_demand = (!tx_ids.is_empty() as usize)
            + (!ext_ids.is_empty() as usize)
            + (!ad_proofs_ids.is_empty() as usize);
        let per_type_total_cap = if types_with_demand == 0 {
            0
        } else {
            total_available_slots.div_ceil(types_with_demand)
        };
        tx_ids.truncate(per_type_total_cap);
        ext_ids.truncate(per_type_total_cap);
        ad_proofs_ids.truncate(per_type_total_cap);

        // Step 3: adaptive bucket cap. Scala's 12/peer/round works
        // because Scala sees many peers. With 1-2 connected peers a
        // small cap (12) would take 16+ rounds to enqueue a full window.
        // With 3+ peers we fall back to Scala's 12 — the per-type cap
        // above already bounds total demand against real capacity.
        //
        // Tested 50 (2026-05-05): per-peer mod ship rate DROPPED from
        // 12-26 → 3-5 mods/heartbeat. Bigger batches starved the
        // dispatch — each peer "consumes" more demand per slot, so
        // fewer requests get issued total. Reverted to 12.
        let n_peers = capacity_filtered.len();
        let max_per_bucket = if n_peers >= 3 {
            12
        } else {
            // min_capacity would be fairer but peers have near-equal
            // budgets at IBD tip; use per-type total / peers rounded up.
            per_type_total_cap
                .div_ceil(n_peers.max(1))
                .clamp(1, MAX_INV_OBJECTS)
        };
        let cfg = ergo_p2p::partition::BucketConfig { max_per_bucket };

        // Step 4: partition. BTreeMap so types iterate ascending —
        // BlockTransactions(102) precedes Extension(108).
        let mut by_type = std::collections::BTreeMap::new();
        if !tx_ids.is_empty() {
            by_type.insert(ModifierTypeId::BlockTransactions.as_byte(), tx_ids);
        }
        if !ext_ids.is_empty() {
            by_type.insert(ModifierTypeId::Extension.as_byte(), ext_ids);
        }
        // ADProofs(104) sorts before Extension(108) in the BTreeMap.
        if !ad_proofs_ids.is_empty() {
            by_type.insert(ModifierTypeId::ADProofs.as_byte(), ad_proofs_ids);
        }
        let buckets = self.section_buckets(&capacity_filtered, &by_type, cfg, now);
        self.download_round = self.download_round.wrapping_add(1);

        // Step 5: register with DeliveryTracker per-peer, emit one
        // SendToPeer per bucket with ONLY the registered IDs
        // (capacity truncation — verified by the test below).
        // `request_force` revives previously-Failed IDs (Mode 2
        // catch-up gap fix) — Unknown IDs behave identically.
        for ((peer, type_id), ids) in buckets {
            for part in ids.chunks(self.delivery.per_request(type_id)) {
                let registered = self.delivery.request_allow_failed(peer, type_id, part, now);
                actions.extend(request_message(peer, type_id, registered));
            }
        }

        actions
    }

    /// HOL (head-of-line) hedge: for every pending block within the download
    /// window whose body sections wait for a peer that has sent no section data
    /// for longer than `hol_threshold`, early-reassign them to a different
    /// capable peer without waiting for the full `DELIVERY_TIMEOUT`. The
    /// sections of the next few blocks are also reassigned when their peer is
    /// busy with others for longer than that timeout. `reassign` keeps the
    /// slow peer late-acceptable, so the first valid delivery wins and the
    /// loser is never penalized — this composes cleanly with the body
    /// delivery-failure streak.
    ///
    /// Covers ALL in-window pending blocks, not just the head of line: a
    /// section several blocks deep still gates assembly once the tip catches
    /// up. Work is self-limiting — only sections actually stuck past
    /// `hol_threshold` are touched. The blocks of a branch that starts below
    /// the applied tip are included.
    ///
    /// Pending headers beside the best-header chain are not hedged.
    ///
    /// Only block-section types (tx, extension) are hedged; headers use the
    /// normal timeout path. `peers` is expected to be the capability-filtered
    /// section-peer set (see the executor wrapper).
    pub fn check_hol_hedges(
        &mut self,
        best_full_block_height: u32,
        hol_threshold: Duration,
        now: Instant,
        peers: &[PeerId],
    ) -> Vec<Action> {
        self.check_hol_hedges_with_suffixes(best_full_block_height, hol_threshold, now, peers, &[])
    }

    /// A non-archive can participate in a hedge only for an explicitly
    /// covered section. An optional hedge never targets a known gap.
    pub(crate) fn check_hol_hedges_with_suffixes(
        &mut self,
        best_full_block_height: u32,
        hol_threshold: Duration,
        now: Instant,
        peers: &[PeerId],
        suffixes: &[PeerId],
    ) -> Vec<Action> {
        /// Blocks next in line, which hold up all others.
        const NEXT_BLOCKS: usize = 4;
        let read_to = self.read_to(now);
        // Snapshot in-window pending header ids first, releasing the
        // sync_state borrow before the delivery/assembly mutations below.
        let window = self.sync_state.download_window() as u32;
        let limit = best_full_block_height.saturating_add(window);
        let header_ids: Vec<[u8; 32]> = self
            .sync_state
            .pending_blocks_iter()
            .filter(|b| b.height <= limit)
            .filter(|b| !self.side_headers.contains(&b.header_id))
            .map(|b| b.header_id)
            .collect();

        // Flatten every expected body section across those blocks.
        let mut section_ids: Vec<(u8, [u8; 32], bool)> = Vec::new();
        for (index, header_id) in header_ids.iter().enumerate() {
            if let Some(ids) = self.assembly.expected_section_ids(header_id) {
                let next = index < NEXT_BLOCKS;
                section_ids.extend(ids.into_iter().map(|(t, id)| (t, id, next)));
            }
        }
        if section_ids.is_empty() {
            return Vec::new();
        }

        let mut by_peer_type: std::collections::HashMap<(PeerId, u8), Vec<[u8; 32]>> =
            std::collections::HashMap::new();
        let mut hedged = 0usize;
        let mut revived_failed = 0usize;

        for (type_id, section_id, next) in section_ids {
            let is_ad_proofs =
                self.requires_proofs && type_id == ModifierTypeId::ADProofs.as_byte();
            if type_id != ModifierTypeId::BlockTransactions.as_byte()
                && type_id != ModifierTypeId::Extension.as_byte()
                && !is_ad_proofs
            {
                continue;
            }
            let capable =
                || {
                    peers
                        .iter()
                        .filter(|p| self.section_coverage(p, type_id, &section_id) != Some(false))
                        .chain(suffixes.iter().filter(|p| {
                            self.section_coverage(p, type_id, &section_id) == Some(true)
                        }))
                        .copied()
                };
            match self.delivery.status(type_id, &section_id) {
                ModifierStatus::Requested => {
                    let Some(waiting) = self.delivery.waiting(type_id, &section_id, read_to) else {
                        continue;
                    };
                    let stuck =
                        waiting.quiet > hol_threshold || (next && waiting.total > DELIVERY_TIMEOUT);
                    if !stuck {
                        continue;
                    }
                    let Some(new_peer) = capable()
                        .filter(|p| {
                            *p != waiting.peer && self.delivery.may_ask(type_id, &section_id, p)
                        })
                        .filter(|p| self.section_copies.may_supply(&section_id, p))
                        .min_by_key(|p| self.copy_source_rank(type_id, &section_id, p, now))
                    else {
                        continue;
                    };
                    if self.delivery.reassign(type_id, &section_id, new_peer, now) {
                        by_peer_type
                            .entry((new_peer, type_id))
                            .or_default()
                            .push(section_id);
                        hedged += 1;
                    }
                }
                ModifierStatus::Failed => {
                    let Some(peer) = capable()
                        .filter(|p| self.delivery.may_ask(type_id, &section_id, p))
                        .filter(|p| self.section_copies.may_supply(&section_id, p))
                        .min_by_key(|p| self.copy_source_rank(type_id, &section_id, p, now))
                    else {
                        continue;
                    };
                    let registered =
                        self.delivery
                            .request_allow_failed(peer, type_id, &[section_id], now);
                    if !registered.is_empty() {
                        by_peer_type
                            .entry((peer, type_id))
                            .or_default()
                            .extend(registered);
                        revived_failed += 1;
                    }
                }
                ModifierStatus::Unknown | ModifierStatus::Received => {}
            }
        }

        let mut actions = Vec::new();
        for ((peer, type_id), ids) in by_peer_type {
            self.delivery.note_one_message(type_id, &ids, &peer);
            actions.extend(request_message(peer, type_id, ids));
        }
        if hedged > 0 || revived_failed > 0 {
            debug!(hedged, revived_failed, "HOL repair");
        }
        actions
    }

    /// Internal: re-request a set of modifier IDs from an alternative peer.
    /// Redistribute `ids` across `peers` using the same bucketed partitioner
    /// as `request_missing_sections_bucketed`. Block-section types (tx, ext)
    /// are grouped and spread evenly; header IDs fall back to per-ID sends to
    /// the first available peer (rare — headers are synced before block IBD).
    ///
    /// The lowest blocks come first. A section whose header is no longer
    /// pending is dropped, and one of a header beside the best chain is left
    /// to the next request round, which keeps it within its share.
    pub(super) fn rerequest_modifiers_bucketed(
        &mut self,
        ids: &[ergo_p2p::delivery::ModifierKey],
        peers: &[PeerId],
        now: Instant,
    ) -> Vec<Action> {
        if peers.is_empty() || ids.is_empty() {
            return Vec::new();
        }

        let mut tx_ids: Vec<[u8; 32]> = Vec::new();
        let mut ext_ids: Vec<[u8; 32]> = Vec::new();
        let mut ad_proofs_ids: Vec<[u8; 32]> = Vec::new();
        let mut header_ids: Vec<[u8; 32]> = Vec::new();

        let mut ids: Vec<_> = ids
            .iter()
            .filter(|(type_id, id)| {
                !ModifierTypeId::is_block_body_section(*type_id)
                    || self
                        .assembly
                        .identify_section(id)
                        .is_some_and(|(_, header_id)| !self.side_headers.contains(&header_id))
            })
            .collect();
        ids.sort_by_key(|(_, id)| {
            self.assembly
                .identify_section(id)
                .and_then(|(_, header_id)| self.sync_state.pending_height(&header_id))
        });

        for (type_id, id) in ids {
            let type_id = *type_id;
            if type_id == ModifierTypeId::BlockTransactions.as_byte() {
                tx_ids.push(*id);
            } else if type_id == ModifierTypeId::Extension.as_byte() {
                ext_ids.push(*id);
            } else if self.requires_proofs && type_id == ModifierTypeId::ADProofs.as_byte() {
                // Preserve type 104 on retry — dropping it into the header
                // fallback would re-request an ADProof section as a Header.
                ad_proofs_ids.push(*id);
            } else if type_id == ModifierTypeId::Header.as_byte() {
                header_ids.push(*id);
            }
        }

        let mut actions = Vec::new();
        for (type_id, ids) in [
            (ModifierTypeId::BlockTransactions, &mut tx_ids),
            (ModifierTypeId::Extension, &mut ext_ids),
            (ModifierTypeId::ADProofs, &mut ad_proofs_ids),
        ] {
            actions.extend(self.request_scarce_sections(type_id.as_byte(), ids, peers, now));
        }

        if !tx_ids.is_empty() || !ext_ids.is_empty() || !ad_proofs_ids.is_empty() {
            const MAX_INV_OBJECTS: usize = 400;
            let n_peers = peers.len();
            let total = tx_ids.len().max(ext_ids.len()).max(ad_proofs_ids.len());
            let max_per_bucket = if n_peers >= 3 {
                12
            } else {
                total.div_ceil(n_peers.max(1)).clamp(1, MAX_INV_OBJECTS)
            };

            let mut by_type = std::collections::BTreeMap::new();
            if !tx_ids.is_empty() {
                by_type.insert(ModifierTypeId::BlockTransactions.as_byte(), tx_ids);
            }
            if !ad_proofs_ids.is_empty() {
                by_type.insert(ModifierTypeId::ADProofs.as_byte(), ad_proofs_ids);
            }
            if !ext_ids.is_empty() {
                by_type.insert(ModifierTypeId::Extension.as_byte(), ext_ids);
            }

            let cfg = ergo_p2p::partition::BucketConfig { max_per_bucket };
            let buckets = self.section_buckets(peers, &by_type, cfg, now);
            self.download_round = self.download_round.wrapping_add(1);

            for ((peer, type_id), bucket_ids) in buckets {
                for part in bucket_ids.chunks(self.delivery.per_request(type_id)) {
                    let registered = self.delivery.request(peer, type_id, part, now);
                    actions.extend(request_message(peer, type_id, registered));
                }
            }
        }

        // Headers: send one message per ID to the first available peer.
        for id in header_ids {
            let type_id = ModifierTypeId::Header.as_byte();
            if let Some(&peer) = peers.first() {
                let registered = self.delivery.request(peer, type_id, &[id], now);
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
        }

        actions
    }

    /// Order in which peers are asked for a section, lowest first. Peers that
    /// were asked for it recently come last, so repeated requests move through
    /// all of them. For a section in `section_copies`, dialed peers come before
    /// the others. Then come peers that announced the block, then the least
    /// loaded.
    fn copy_source_rank(
        &self,
        type_id: u8,
        section_id: &[u8; 32],
        peer: &PeerId,
        now: Instant,
    ) -> (bool, bool, bool, bool, u8, usize) {
        let tracked = type_id == ModifierTypeId::BlockTransactions.as_byte()
            && self.section_copies.is_tracked(section_id);
        let announced = self
            .assembly
            .identify_section(section_id)
            .is_some_and(|(_, header_id)| self.side_headers.is_announced_by(&header_id, peer));
        (
            self.delivery.asked_recently(type_id, section_id, peer),
            tracked && !self.section_copies.is_dialed(peer),
            !announced,
            self.delivery.recently_declined(peer, type_id, now),
            super::section_peers::rank(self.section_coverage(peer, type_id, section_id)),
            self.delivery.inflight_count(peer),
        )
    }

    /// Take the sections that are hard to get out of `ids` and request each
    /// from one peer that may still supply it, in the order of
    /// [`Self::copy_source_rank`]. These are the sections in `section_copies`
    /// and those that several peers did not deliver. The others are spread over
    /// the peers without regard to who was asked before.
    fn request_scarce_sections(
        &mut self,
        type_id: u8,
        ids: &mut Vec<[u8; 32]>,
        peers: &[PeerId],
        now: Instant,
    ) -> Vec<Action> {
        /// Peers that did not deliver before a section counts as hard to get.
        const MISSES: usize = 2;
        /// Such sections per call; more than that is a sign of slow peers.
        const MAX_BY_MISSES: usize = 64;
        let is_tx = type_id == ModifierTypeId::BlockTransactions.as_byte();
        let mut by_misses = 0;
        let (scarce, rest): (Vec<_>, Vec<_>) = ids.iter().copied().partition(|id| {
            if is_tx && self.section_copies.is_tracked(id) {
                return true;
            }
            let missed =
                by_misses < MAX_BY_MISSES && self.delivery.recent_misses(type_id, id) >= MISSES;
            by_misses += usize::from(missed);
            missed
        });
        *ids = rest;
        let mut actions = Vec::new();
        for id in scarce {
            let Some(peer) = peers
                .iter()
                .copied()
                .filter(|p| self.delivery.may_ask(type_id, &id, p))
                .filter(|p| !is_tx || self.section_copies.may_supply(&id, p))
                .min_by_key(|p| self.copy_source_rank(type_id, &id, p, now))
            else {
                continue;
            };
            let ids = self
                .delivery
                .request_allow_failed(peer, type_id, &[id], now);
            if ids.is_empty() {
                continue;
            }
            if let Ok(payload) = message::serialize_inv(&InvData { type_id, ids }) {
                actions.push(Action::SendToPeer {
                    peer,
                    code: message::CODE_REQUEST_MODIFIER,
                    payload,
                });
            }
        }
        actions
    }

    /// Whether the node is in Initial Block Download mode.
    pub fn is_ibd(&self) -> bool {
        self.sync_state.is_ibd()
    }

    /// Request header modifiers by id from a specific peer. Used to walk
    /// backwards from an orphan chain when a peer gave us headers whose
    /// ultimate parent isn't in our store (fork scenario — canonical
    /// reorg past our `best_header`). `finalize_header`'s cumulative-
    /// score comparison handles the actual fork-choice swap once the
    /// missing parents arrive, so this does nothing more than register
    /// the request with the delivery tracker and emit the wire message.
    ///
    /// Returns one `SendToPeer(RequestModifier, Header, ids)` action per
    /// nonempty wire-sized chunk.
    /// Empty when all requested ids are already in-flight or received.
    /// Previously failed IDs are revived here: orphan roots are required to
    /// stitch a fork back to a known ancestor, and later peers may deliver
    /// headers that earlier peers timed out on.
    pub fn request_missing_header_parents(
        &mut self,
        peer: PeerId,
        parent_ids: &[[u8; 32]],
        now: Instant,
    ) -> Vec<Action> {
        let type_id = ModifierTypeId::Header.as_byte();
        let mut actions = Vec::new();
        // Bound before delivery registration: every registered request must
        // have an encodable wire message, including parent walks above 400 IDs.
        for chunk in parent_ids.chunks(message::MAX_INV_OBJECTS) {
            let registered = self
                .delivery
                .request_allow_failed(peer, type_id, chunk, now);
            if registered.is_empty() {
                continue;
            }
            let payload = message::serialize_inv(&InvData {
                type_id,
                ids: registered,
            })
            .expect("known header type and wire-sized delivery chunk");
            actions.push(Action::SendToPeer {
                peer,
                code: message::CODE_REQUEST_MODIFIER,
                payload,
            });
        }
        actions
    }
}
