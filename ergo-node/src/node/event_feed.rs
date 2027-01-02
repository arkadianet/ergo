//! Operator event feed: a bounded ring of node-lifecycle events for the
//! dashboard's live feed (`GET /api/v1/events`).
//!
//! Pure observability — never feeds sync, consensus, or peer scoring.
//! Events are DERIVED, not instrumented: one call site (`snapshot_emit`)
//! diffs successive per-tick observations (tips, peer set, indexer status)
//! that are already collected on the hot path, so no subsystem grows an
//! event hook. The ring is BOUNDED (FIFO eviction at [`EventFeedRing::CAP`])
//! and each event carries a monotonically increasing `seq` so a polling
//! client can resume with `?since=<seq>` without missing or duplicating
//! entries (gaps mean eviction — the client shows "…" and moves on).

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;

/// One operator-visible event.
#[derive(Debug, Clone)]
pub(crate) struct FeedEvent {
    /// Monotonic sequence number (starts at 1, never reused).
    pub(crate) seq: u64,
    /// Wall-clock time the event was derived, unix ms.
    pub(crate) unix_ms: u64,
    pub(crate) kind: FeedEventKind,
}

/// Event taxonomy, v1. Deliberately coarse — an operator feed, not a
/// firehose (per-tx mempool churn is intentionally absent). Header ids are
/// hex strings: they exist only to be serialized into the API snapshot.
#[derive(Debug, Clone)]
pub(crate) enum FeedEventKind {
    /// A full block reached the committed tip.
    BlockApplied {
        height: u32,
        header_id: String,
        txs: u32,
        size_bytes: u64,
    },
    /// The best-chain tip changed across a fork. Dropped ids are best-effort
    /// names from the last committed 32-block tail, not a full fork walk.
    Reorg {
        height: u32,
        header_id: String,
        depth: u32,
        dropped_header_ids: Vec<String>,
        /// Tx ids the rollback returned to the mempool (capped at
        /// [`super::state::ReorgEnrichment::RETURNED_IDS_CAP`]).
        returned_tx_ids: Vec<String>,
        /// Uncapped count of returned txs (honesty for the cap).
        returned_txs_total: u32,
        /// Peer that FIRST delivered the winning tip header, when the
        /// deliverer ring still remembers it.
        delivered_by: Option<String>,
    },
    PeerConnected {
        addr: String,
    },
    PeerDisconnected {
        addr: String,
    },
    /// The extra-index status label changed (syncing/caught_up/halted).
    IndexerStatus {
        status: String,
        detail: Option<String>,
    },
    /// Terminal deep-fork wedge detected: the best-header chain forks below
    /// the rollback window and block apply is permanently stuck at this tip
    /// (resync required). Emitted once per distinct stuck tip.
    /// Shadow validation confirmed a divergence vs the reference node.
    ShadowDivergence {
        kind: String,
        height: u32,
        ours: String,
        theirs: String,
    },
    SyncWedged {
        height: u32,
        header_id: String,
    },
}

/// Previous-tick observations the differ compares against. `primed=false`
/// (the boot state) means the first tick only SEEDS this — otherwise boot
/// would flood the feed with a synthetic connect-event per peer and a
/// block-event for the standing tip.
#[derive(Default)]
pub(crate) struct FeedPrev {
    pub(crate) primed: bool,
    pub(crate) tip_height: u32,
    pub(crate) tip_id: String,
    pub(crate) recent: Vec<(u32, String)>,
    // The public feed can only retract headers it actually announced.
    // Keep this separate from the full diagnostic tail.
    announced: HashSet<String>,
    pub(crate) peers: HashSet<SocketAddr>,
    pub(crate) indexer_status: Option<String>,
    /// Stuck-tip id of the last-reported deep-fork wedge, so the standing
    /// wedge (re-observed every tick) emits once per distinct stuck tip.
    pub(crate) sync_wedged: Option<String>,
    /// Identity `(kind, height)` of the last-reported shadow divergence, so
    /// a standing (latched) divergence emits once per distinct incident.
    pub(crate) shadow_diverged: Option<(String, u32)>,
}

// Peer churn has its own cap. The recent-height window bounds block events.
pub(crate) const EVENT_WINDOW: u32 = 200;
const MAX_PEER_EVENTS_PER_TICK: usize = 16;
const RECENT_BLOCKS_CAP: usize = 32;

/// Both the block feed and the index announce the tip and its 199
/// predecessors, about 6 h 40 min at two minutes per block. This window
/// is independent of the operator's undo retention.
pub(crate) fn recent_for_events(height: u32, tip: u32) -> bool {
    tip.saturating_sub(height) < EVENT_WINDOW
}

/// One tick's worth of observations, all already collected on the
/// snapshot-emit hot path — deriving events costs set-diffs only.
pub(crate) struct FeedObservation<'a> {
    pub(crate) unix_ms: u64,
    pub(crate) tip_height: u32,
    /// Used only to filter old blocks, never to advance the committed cursor.
    pub(crate) header_height: u32,
    /// Hex id of the best FULL block ("" when no tip yet).
    pub(crate) tip_id: String,
    /// Recent committed blocks, newest first: (height, header_id_hex, txs, size).
    pub(crate) recent: &'a [(u32, String, u32, u64)],
    pub(crate) peers: HashSet<SocketAddr>,
    /// Extra-index status label + optional halt detail; `None` = disabled.
    pub(crate) indexer_status: Option<(String, Option<String>)>,
    /// Deep-fork wedge `(stuck_height, stuck_id_hex)`; `None` = not wedged.
    pub(crate) sync_wedged: Option<(u32, String)>,
    /// Active shadow divergence `(kind, height, ours, theirs)`; `None` =
    /// chains agree or the mode is off.
    pub(crate) shadow_diverged: Option<(String, u32, String, String)>,
    /// Mempool/peer enrichment for the most recent rollback, recorded on
    /// the tip-change path (`handle_mempool_tick`). Matched to a detected
    /// reorg BY TIP ID — a non-matching (stale) enrichment attaches nothing.
    pub(crate) reorg_enrichment: Option<&'a super::state::ReorgEnrichment>,
}

/// The feed keys peers by their displayed endpoints. IPv6 flow information
/// is not part of the displayed address, but the scope id is.
pub(crate) fn peer_key(mut addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = &mut addr {
        v6.set_flowinfo(0);
    }
    addr
}

fn recent_tail(recent: &[(u32, String, u32, u64)]) -> Vec<(u32, String)> {
    recent
        .iter()
        .take(RECENT_BLOCKS_CAP)
        .map(|(height, id, ..)| (*height, id.clone()))
        .collect()
}

fn dropped_header_ids(prev: &FeedPrev, recent: &[(u32, String, u32, u64)]) -> Vec<String> {
    let now: HashSet<&str> = recent.iter().map(|(_, id, ..)| id.as_str()).collect();
    let mut dropped = Vec::new();

    // Oldest-first gives stable API/WS payloads. This is intentionally capped
    // to the committed tail; deeper orphan names require a real fork walk.
    // The oldest rows also disappear when a new block shifts the tail.
    // A shared header commits to all of its ancestors.
    let common = prev
        .recent
        .iter()
        .filter(|(_, id)| now.contains(id.as_str()))
        .map(|(height, _)| *height)
        .max();
    for (height, id) in prev.recent.iter().rev() {
        if common.is_none_or(|h| *height > h) && !dropped.iter().any(|d| d == id) {
            dropped.push(id.clone());
            if dropped.len() == RECENT_BLOCKS_CAP {
                break;
            }
        }
    }

    if !prev.tip_id.is_empty()
        && !now.contains(prev.tip_id.as_str())
        && !dropped.iter().any(|id| id == &prev.tip_id)
    {
        if dropped.len() == RECENT_BLOCKS_CAP {
            dropped.remove(0);
        }
        dropped.push(prev.tip_id.clone());
    }

    dropped
}

/// Push one reorg onto the coarse ring and the postmortem list.
fn push_reorg(
    ring: &mut EventFeedRing,
    reorgs: &mut Vec<super::reorg_history::ReorgRecord>,
    obs: &FeedObservation<'_>,
    height: u32,
    header_id: String,
    prev: &mut FeedPrev,
) {
    let unix_ms = obs.unix_ms;
    let enrichment = obs.reorg_enrichment;
    let dropped_header_ids = dropped_header_ids(prev, obs.recent);
    let depth = dropped_header_ids.len() as u32;
    let orphans_truncated = dropped_header_ids.len() >= RECENT_BLOCKS_CAP;
    // Attach the tip-change enrichment ONLY when it demonstrably belongs to
    // this reorg (same winning tip id) — a stale record attaches nothing.
    let matched = enrichment.filter(|e| e.tip_id == header_id);
    let (returned_tx_ids, returned_txs_total, delivered_by) = match matched {
        Some(e) => (
            e.returned_tx_ids.clone(),
            e.returned_txs_total,
            e.delivered_by.clone(),
        ),
        None => (Vec::new(), 0, None),
    };
    reorgs.push(super::reorg_history::ReorgRecord {
        unix_ms,
        height,
        header_id: header_id.clone(),
        depth,
        dropped_header_ids: dropped_header_ids.clone(),
        orphans_truncated,
        returned_tx_ids: returned_tx_ids.clone(),
        returned_txs_total,
        delivered_by: delivered_by.clone(),
    });
    let mut dropped_header_ids = dropped_header_ids;
    dropped_header_ids.retain(|id| prev.announced.remove(id));
    if dropped_header_ids.is_empty() {
        return;
    }
    // The reorg itself names its winning header. A later replacement
    // of that same height must be able to retract it, too.
    prev.announced.insert(header_id.clone());
    ring.push(
        unix_ms,
        FeedEventKind::Reorg {
            height,
            header_id,
            depth: dropped_header_ids.len() as u32,
            dropped_header_ids,
            returned_tx_ids,
            returned_txs_total,
            delivered_by,
        },
    );
}

/// Diff `obs` against `prev`, appending derived events to `ring`, then
/// advance `prev`. First call only primes.
///
/// CONSISTENCY CONTRACT: `obs.tip_height`/`obs.tip_id` MUST come from the
/// same source as `obs.recent` (the COMMITTED tail — see the snapshot_emit
/// call site). Feeding the in-memory tip here while `recent` reflects the
/// committed chain would advance the cursor past heights that are not in
/// `recent` yet during the async-persist window, permanently losing their
/// block events.
pub(crate) fn derive_events(
    ring: &mut EventFeedRing,
    prev: &mut FeedPrev,
    obs: FeedObservation,
) -> Vec<super::reorg_history::ReorgRecord> {
    let mut reorgs = Vec::new();
    if prev.primed {
        // Emit each eligible block that committed since the previous tick.
        if obs.tip_height > prev.tip_height {
            // Reorg-with-advance: if the committed tail still covers our
            // previous tip height but shows a DIFFERENT id there, the old
            // tip was replaced on the way up — surface the reorg before its
            // replacement blocks. (Deeper reorgs than the 32-block tail
            // can't be distinguished from plain advances and are reported
            // as block_applied only — documented at the API level.)
            if !prev.tip_id.is_empty() {
                if let Some((_, id, ..)) = obs.recent.iter().find(|(h, ..)| *h == prev.tip_height) {
                    if *id != prev.tip_id {
                        push_reorg(ring, &mut reorgs, &obs, prev.tip_height, id.clone(), prev);
                    }
                }
            }
            let event_tip = obs.header_height.max(obs.tip_height);
            let mut newly: Vec<_> = obs
                .recent
                .iter()
                .filter(|(h, ..)| {
                    *h > prev.tip_height && *h <= obs.tip_height && recent_for_events(*h, event_tip)
                })
                .collect();
            newly.sort_by_key(|(h, ..)| *h); // oldest first for feed order
            for (h, id, txs, size) in newly {
                prev.announced.insert(id.clone());
                ring.push(
                    obs.unix_ms,
                    FeedEventKind::BlockApplied {
                        height: *h,
                        header_id: id.clone(),
                        txs: *txs,
                        size_bytes: *size,
                    },
                );
            }
        } else if !obs.tip_id.is_empty() && obs.tip_id != prev.tip_id {
            // Same-or-lower height with a different tip id = reorg.
            push_reorg(
                ring,
                &mut reorgs,
                &obs,
                obs.tip_height,
                obs.tip_id.clone(),
                prev,
            );
        }

        // Format only the changes. Sort by displayed address before
        // capping, even when numeric port order would differ. Overflow
        // is dropped, not deferred.
        let changes = |to: &HashSet<SocketAddr>, from: &HashSet<SocketAddr>| {
            let mut addresses: Vec<_> = to.difference(from).map(ToString::to_string).collect();
            addresses.sort_unstable();
            addresses.into_iter().take(MAX_PEER_EVENTS_PER_TICK)
        };
        for addr in changes(&obs.peers, &prev.peers) {
            ring.push(obs.unix_ms, FeedEventKind::PeerConnected { addr });
        }
        for addr in changes(&prev.peers, &obs.peers) {
            ring.push(obs.unix_ms, FeedEventKind::PeerDisconnected { addr });
        }
        prev.peers = obs.peers;

        // Indexer status transition (skips the disabled=None case entirely).
        if let Some((status, detail)) = &obs.indexer_status {
            if prev.indexer_status.as_deref() != Some(status.as_str()) {
                ring.push(
                    obs.unix_ms,
                    FeedEventKind::IndexerStatus {
                        status: status.clone(),
                        detail: detail.clone(),
                    },
                );
                prev.indexer_status = Some(status.clone());
            }
        }

        // Deep-fork wedge transition: the wedge is a standing condition
        // re-observed every tick, so emit once per distinct stuck tip.
        // Recovery needs no counterpart event — block apply resuming shows
        // up as block_applied entries.
        match &obs.sync_wedged {
            Some((height, id)) if prev.sync_wedged.as_deref() != Some(id.as_str()) => {
                ring.push(
                    obs.unix_ms,
                    FeedEventKind::SyncWedged {
                        height: *height,
                        header_id: id.clone(),
                    },
                );
                prev.sync_wedged = Some(id.clone());
            }
            Some(_) => {}
            None => prev.sync_wedged = None,
        }

        // Shadow divergence: latched upstream (the watch task keeps ONE
        // active divergence); emit once per distinct incident identity, and
        // re-arm when it clears so a NEW divergence emits again.
        match &obs.shadow_diverged {
            Some((kind, height, ours, theirs))
                if prev.shadow_diverged.as_ref() != Some(&(kind.clone(), *height)) =>
            {
                ring.push(
                    obs.unix_ms,
                    FeedEventKind::ShadowDivergence {
                        kind: kind.clone(),
                        height: *height,
                        ours: ours.clone(),
                        theirs: theirs.clone(),
                    },
                );
                prev.shadow_diverged = Some((kind.clone(), *height));
            }
            Some(_) => {}
            None => prev.shadow_diverged = None,
        }
    } else {
        prev.primed = true;
        prev.peers = obs.peers;
        prev.indexer_status = obs.indexer_status.as_ref().map(|(s, _)| s.clone());
        // Seed the wedge key too: a node that BOOTS wedged should still
        // report it, so deliberately do NOT seed silently — leaving prev
        // empty makes the first primed tick emit the standing wedge.
        prev.sync_wedged = None;
    }
    // A transient gap can heal without changing the tip. Compare the
    // complete retained tail before skipping the copy and announcement scan.
    if prev.tip_height != obs.tip_height
        || prev.tip_id != obs.tip_id
        || !prev.recent.iter().map(|(h, id)| (h, id)).eq(obs
            .recent
            .iter()
            .take(RECENT_BLOCKS_CAP)
            .map(|(h, id, ..)| (h, id)))
    {
        prev.recent = recent_tail(obs.recent);
        prev.announced
            .retain(|id| prev.recent.iter().any(|(_, current)| current == id));
    }
    prev.tip_height = obs.tip_height;
    if !obs.tip_id.is_empty() {
        prev.tip_id = obs.tip_id;
    }
    reorgs
}

/// Bounded FIFO event ring.
pub(crate) struct EventFeedRing {
    events: VecDeque<FeedEvent>,
    next_seq: u64,
}

impl EventFeedRing {
    /// Retention bound. 512 events comfortably covers hours of normal
    /// operation (a block + a little peer churn per two minutes) while
    /// keeping worst-case memory trivial.
    pub(crate) const CAP: usize = 512;

    pub(crate) fn new() -> Self {
        Self {
            events: VecDeque::new(),
            next_seq: 1,
        }
    }

    /// Append an event. At [`Self::CAP`], prefer evicting a non-`reorg`
    /// event so up to [`Self::PIN_REORGS`] recent reorgs survive peer-churn
    /// floods. If the ring is all reorgs (or already over the pin), fall
    /// back to plain FIFO.
    pub(crate) fn push(&mut self, unix_ms: u64, kind: FeedEventKind) {
        if self.events.len() == Self::CAP {
            self.evict_one_for_capacity();
        }
        self.events.push_back(FeedEvent {
            seq: self.next_seq,
            unix_ms,
            kind,
        });
        self.next_seq += 1;
    }

    /// Prefer dropping the oldest non-reorg; otherwise FIFO.
    fn evict_one_for_capacity(&mut self) {
        let reorg_count = self
            .events
            .iter()
            .filter(|e| matches!(e.kind, FeedEventKind::Reorg { .. }))
            .count();
        if reorg_count <= Self::PIN_REORGS {
            if let Some(idx) = self
                .events
                .iter()
                .position(|e| !matches!(e.kind, FeedEventKind::Reorg { .. }))
            {
                self.events.remove(idx);
                return;
            }
        }
        self.events.pop_front();
    }

    /// How many `reorg` events to protect from peer-churn eviction.
    pub(crate) const PIN_REORGS: usize = 16;

    /// Latest `n` events, oldest→newest, for snapshot projection.
    pub(crate) fn latest(&self, n: usize) -> Vec<FeedEvent> {
        let skip = self.events.len().saturating_sub(n);
        self.events.iter().skip(skip).cloned().collect()
    }

    /// Highest sequence number handed out (0 = nothing yet).
    pub(crate) fn latest_seq(&self) -> u64 {
        self.next_seq - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_n(ring: &mut EventFeedRing, n: usize) {
        for i in 0..n {
            ring.push(
                i as u64,
                FeedEventKind::PeerConnected {
                    addr: format!("10.0.0.{i}:9030"),
                },
            );
        }
    }

    /// Sequences are monotonic from 1 and survive eviction.
    #[test]
    fn seq_is_monotonic_across_eviction() {
        let mut ring = EventFeedRing::new();
        push_n(&mut ring, EventFeedRing::CAP + 10);
        assert_eq!(ring.latest_seq(), (EventFeedRing::CAP + 10) as u64);
        let latest = ring.latest(EventFeedRing::CAP + 100);
        assert_eq!(latest.len(), EventFeedRing::CAP, "bounded at CAP");
        assert_eq!(latest.first().unwrap().seq, 11, "oldest 10 evicted FIFO");
        assert_eq!(latest.last().unwrap().seq, (EventFeedRing::CAP + 10) as u64);
    }

    /// Peer churn must not wipe a pinned reorg from the coarse ring.
    #[test]
    fn peer_flood_preserves_pinned_reorg() {
        let mut ring = EventFeedRing::new();
        ring.push(
            1,
            FeedEventKind::Reorg {
                height: 100,
                header_id: "new".into(),
                depth: 1,
                dropped_header_ids: vec!["old".into()],
                returned_tx_ids: Vec::new(),
                returned_txs_total: 0,
                delivered_by: None,
            },
        );
        push_n(&mut ring, EventFeedRing::CAP); // fill + force eviction
        let reorgs: Vec<_> = ring
            .latest(EventFeedRing::CAP)
            .into_iter()
            .filter(|e| matches!(e.kind, FeedEventKind::Reorg { .. }))
            .collect();
        assert_eq!(reorgs.len(), 1, "pinned reorg must survive peer flood");
        assert_eq!(reorgs[0].seq, 1);
    }

    /// `latest(n)` returns the newest n, oldest first.
    #[test]
    fn latest_returns_newest_in_order() {
        let mut ring = EventFeedRing::new();
        push_n(&mut ring, 5);
        let l = ring.latest(3);
        assert_eq!(l.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4, 5]);
    }

    /// Empty ring: latest_seq 0, latest() empty.
    #[test]
    fn empty_ring_is_calm() {
        let ring = EventFeedRing::new();
        assert_eq!(ring.latest_seq(), 0);
        assert!(ring.latest(10).is_empty());
    }

    // ---- derive_events (the differ) ----

    fn obs<'a>(
        tip: (u32, &str),
        recent: &'a [(u32, String, u32, u64)],
        peers: &[&str],
        indexer: Option<(&str, Option<&str>)>,
    ) -> FeedObservation<'a> {
        FeedObservation {
            unix_ms: 1_000,
            tip_height: tip.0,
            header_height: tip.0,
            tip_id: tip.1.to_string(),
            recent,
            peers: peers.iter().map(|s| peer_key(s.parse().unwrap())).collect(),
            indexer_status: indexer.map(|(s, d)| (s.to_string(), d.map(|x| x.to_string()))),
            sync_wedged: None,
            shadow_diverged: None,
            reorg_enrichment: None,
        }
    }

    fn after_announcement(tip: (u32, &str), recent: &[(u32, String, u32, u64)]) -> FeedPrev {
        let mut prev = FeedPrev::default();
        let mut ring = EventFeedRing::new();
        derive_events(&mut ring, &mut prev, obs((0, ""), &[], &[], None));
        derive_events(&mut ring, &mut prev, obs(tip, recent, &[], None));
        prev
    }

    fn blk(h: u32, id: &str) -> (u32, String, u32, u64) {
        (h, id.to_string(), 1, 1_000)
    }

    fn kinds(ring: &EventFeedRing) -> Vec<String> {
        ring.latest(usize::MAX)
            .into_iter()
            .map(|e| match e.kind {
                FeedEventKind::BlockApplied { height, .. } => format!("block:{height}"),
                FeedEventKind::Reorg { height, .. } => format!("reorg:{height}"),
                FeedEventKind::PeerConnected { addr } => format!("peer+:{addr}"),
                FeedEventKind::PeerDisconnected { addr } => format!("peer-:{addr}"),
                FeedEventKind::IndexerStatus { status, .. } => format!("index:{status}"),
                FeedEventKind::SyncWedged { height, .. } => format!("wedged:{height}"),
                FeedEventKind::ShadowDivergence { kind, height, .. } => {
                    format!("shadow:{kind}:{height}")
                }
            })
            .collect()
    }

    /// The first tick primes the differ — a standing tip, a full peer set,
    /// and a live indexer must NOT fabricate events at boot.
    #[test]
    fn first_tick_primes_without_events() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let recent = [blk(100, "aa")];
        derive_events(
            &mut ring,
            &mut prev,
            obs(
                (100, "aa"),
                &recent,
                &["1.1.1.1:1"],
                Some(("caught_up", None)),
            ),
        );
        assert!(kinds(&ring).is_empty());
        assert_eq!(prev.tip_height, 100);
        assert!(prev.primed);
    }

    #[test]
    fn a_reorg_retracts_only_announced_blocks_but_diagnostics_keep_the_whole_fork() {
        for last in [800, 801] {
            let mut ring = EventFeedRing::new();
            let mut prev = FeedPrev::default();
            derive_events(&mut ring, &mut prev, obs((799, "base"), &[], &[], None));
            let previous = [blk(801, "seen"), blk(800, "silent")];
            let mut tick = obs(
                (last, if last == 801 { "seen" } else { "silent" }),
                &previous[(801 - last) as usize..],
                &[],
                None,
            );
            tick.header_height = 1_000;
            derive_events(&mut ring, &mut prev, tick);
            let replacement = [blk(801, "newer"), blk(800, "other")];
            let mut tick = obs((801, "newer"), &replacement, &[], None);
            tick.header_height = 1_001;
            let history = derive_events(&mut ring, &mut prev, tick);
            assert_eq!(history.len(), 1);
            assert_eq!(history[0].depth, last - 799);
            if last == 800 {
                assert!(ring.latest(10).is_empty());
            } else {
                assert_eq!(kinds(&ring), ["block:801", "reorg:801"]);
                let events = ring.latest(10);
                let FeedEventKind::Reorg {
                    depth,
                    dropped_header_ids,
                    ..
                } = &events[1].kind
                else {
                    panic!()
                };
                assert_eq!(*depth, 1);
                assert_eq!(dropped_header_ids, &["seen"]);
            }
        }
    }

    #[test]
    fn a_sliding_tail_does_not_retract_a_shared_ancestor() {
        let mut ring = EventFeedRing::new();
        let original: Vec<_> = (1..=32).rev().map(|h| blk(h, &format!("a{h}"))).collect();
        let mut prev = after_announcement((32, "a32"), &original);
        let mut next = vec![blk(33, "b33"), blk(32, "b32")];
        next.extend_from_slice(&original[1..31]);
        let history = derive_events(&mut ring, &mut prev, obs((33, "b33"), &next, &[], None));
        assert_eq!(history[0].dropped_header_ids, ["a32"]);
        assert_eq!(kinds(&ring), ["reorg:32", "block:33"]);
        assert_eq!(prev.announced.len(), RECENT_BLOCKS_CAP);
        // A winning tip named by a reorg can itself be replaced.
        next[0] = blk(33, "c33");
        next[1] = blk(32, "c32");
        derive_events(&mut ring, &mut prev, obs((33, "c33"), &next, &[], None));
        let events = ring.latest(1);
        let FeedEventKind::Reorg {
            dropped_header_ids, ..
        } = &events[0].kind
        else {
            panic!()
        };
        assert_eq!(dropped_header_ids, &["b32", "b33"]);
    }

    #[test]
    fn historical_blocks_advance_the_cursor_without_announcements() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let first = [blk(798, "a")];
        derive_events(&mut ring, &mut prev, obs((798, "a"), &first, &[], None));
        let past = [blk(799, "b"), blk(798, "a")];
        let mut tick = obs((799, "b"), &past, &["192.0.2.1:9030"], None);
        tick.header_height = 1_000;
        derive_events(&mut ring, &mut prev, tick);
        assert_eq!(kinds(&ring), ["peer+:192.0.2.1:9030"]);
        assert_eq!(prev.tip_height, 799);

        // The first of three new blocks falls outside the last 200.
        let crossing = [blk(802, "e"), blk(801, "d"), blk(800, "c"), blk(799, "b")];
        let mut tick = obs((802, "e"), &crossing, &["192.0.2.1:9030"], None);
        tick.header_height = 1_000;
        derive_events(&mut ring, &mut prev, tick);
        assert_eq!(
            kinds(&ring),
            ["peer+:192.0.2.1:9030", "block:801", "block:802"]
        );
        assert_eq!(prev.tip_height, 802);
        // A header rollback alone does not replay the skipped blocks.
        derive_events(
            &mut ring,
            &mut prev,
            obs((802, "e"), &crossing, &["192.0.2.1:9030"], None),
        );
        assert_eq!(ring.latest_seq(), 3);
    }

    /// The deep-fork wedge is a standing condition re-observed every tick:
    /// it must emit once per distinct stuck tip — no per-tick duplicates —
    /// Reorg enrichment attaches ONLY when the recorded rollback belongs to
    /// the detected reorg (same winning tip id); a stale record from an
    /// earlier rollback attaches nothing.
    #[test]
    fn reorg_enrichment_attaches_by_tip_id_only() {
        let mut ring = EventFeedRing::new();
        let r1 = [blk(10, "A")];
        let mut prev = after_announcement((10, "A"), &r1);

        // Tip replaced at the same height WITH a matching enrichment.
        let r2 = [blk(10, "B")];
        let mut o = obs((10, "B"), &r2, &[], None);
        let enrichment = super::super::state::ReorgEnrichment {
            tip_id: "B".to_string(),
            returned_tx_ids: vec!["t1".into(), "t2".into()],
            returned_txs_total: 2,
            delivered_by: Some("9.9.9.9:9030".into()),
        };
        o.reorg_enrichment = Some(&enrichment);
        derive_events(&mut ring, &mut prev, o);
        match &ring.latest(usize::MAX)[0].kind {
            FeedEventKind::Reorg {
                returned_tx_ids,
                returned_txs_total,
                delivered_by,
                ..
            } => {
                assert_eq!(
                    returned_tx_ids.as_slice(),
                    ["t1".to_string(), "t2".to_string()]
                );
                assert_eq!(*returned_txs_total, 2);
                assert_eq!(delivered_by.as_deref(), Some("9.9.9.9:9030"));
            }
            other => panic!("expected reorg, got {other:?}"),
        }

        // A SECOND reorg with a STALE enrichment (still tip B) → nothing
        // attaches to the new tip C's event.
        let r3 = [blk(10, "C")];
        let mut o = obs((10, "C"), &r3, &[], None);
        let enrichment = super::super::state::ReorgEnrichment {
            tip_id: "B".to_string(),
            returned_tx_ids: vec!["t1".into()],
            returned_txs_total: 1,
            delivered_by: None,
        };
        o.reorg_enrichment = Some(&enrichment);
        derive_events(&mut ring, &mut prev, o);
        match &ring.latest(usize::MAX)[1].kind {
            FeedEventKind::Reorg {
                returned_tx_ids,
                returned_txs_total,
                delivered_by,
                ..
            } => {
                assert!(returned_tx_ids.is_empty(), "stale enrichment ignored");
                assert_eq!(*returned_txs_total, 0);
                assert!(delivered_by.is_none());
            }
            other => panic!("expected reorg, got {other:?}"),
        }
    }

    /// A latched shadow divergence emits once per incident identity, stays
    /// quiet while standing, and re-arms after clearing so a NEW divergence
    /// (different height or kind) reports again.
    #[test]
    fn shadow_divergence_emits_once_per_incident() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let recent = [blk(100, "aa")];
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &recent, &[], None));

        let diverged = |kind: &str, h: u32| {
            let mut o = obs((100, "aa"), &recent, &[], None);
            o.shadow_diverged = Some((kind.to_string(), h, "oo".into(), "tt".into()));
            o
        };
        derive_events(&mut ring, &mut prev, diverged("header_mismatch", 97));
        // Standing latch: no duplicate.
        derive_events(&mut ring, &mut prev, diverged("header_mismatch", 97));
        assert_eq!(kinds(&ring), vec!["shadow:header_mismatch:97"]);

        // Cleared, then a NEW incident (stall) reports again.
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &recent, &[], None));
        derive_events(&mut ring, &mut prev, diverged("tip_stall", 100));
        assert_eq!(
            kinds(&ring),
            vec!["shadow:header_mismatch:97", "shadow:tip_stall:100"]
        );
    }

    /// and re-arm after recovery so a later wedge on a new tip reports.
    #[test]
    fn sync_wedged_emits_once_per_stuck_tip() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let recent = [blk(100, "aa")];
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &recent, &[], None));

        let wedged = |id: &str, h: u32| {
            let mut o = obs((100, "aa"), &recent, &[], None);
            o.sync_wedged = Some((h, id.to_string()));
            o
        };
        derive_events(&mut ring, &mut prev, wedged("aa", 100));
        derive_events(&mut ring, &mut prev, wedged("aa", 100)); // same tip: no dup
        assert_eq!(kinds(&ring), vec!["wedged:100"]);

        // Cleared, then wedged again on a NEW stuck tip: reports again.
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &recent, &[], None));
        derive_events(&mut ring, &mut prev, wedged("bb", 105));
        assert_eq!(kinds(&ring), vec!["wedged:100", "wedged:105"]);
    }

    /// A repeated identical observation emits nothing (idempotent tick).
    #[test]
    fn identical_tick_emits_nothing() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let recent = [blk(100, "aa")];
        for _ in 0..3 {
            derive_events(
                &mut ring,
                &mut prev,
                obs((100, "aa"), &recent, &["1.1.1.1:1"], None),
            );
        }
        assert!(kinds(&ring).is_empty());
    }

    /// A single tick can contain more than four eligible blocks.
    #[test]
    fn a_short_catch_up_announces_every_eligible_block_in_order() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let r0 = [blk(100, "aa")];
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &r0, &[], None));
        // Advance by six within one snapshot tick.
        let r1: Vec<_> = (101..=106).map(|h| blk(h, &format!("b{h}"))).collect();
        derive_events(&mut ring, &mut prev, obs((106, "b106"), &r1, &[], None));
        assert_eq!(
            kinds(&ring),
            vec![
                "block:101",
                "block:102",
                "block:103",
                "block:104",
                "block:105",
                "block:106"
            ]
        );
        assert_eq!(prev.tip_height, 106);
    }

    /// Same-height tip-id change = reorg.
    #[test]
    fn same_height_reorg_emits() {
        let mut ring = EventFeedRing::new();
        let r0 = [blk(100, "aa")];
        let mut prev = after_announcement((100, "aa"), &r0);
        let r1 = [blk(100, "bb")];
        derive_events(&mut ring, &mut prev, obs((100, "bb"), &r1, &[], None));
        assert_eq!(kinds(&ring), vec!["reorg:100"]);
        assert_eq!(prev.tip_id, "bb");
    }

    #[test]
    fn reorg_same_height_lists_replaced_tip_as_dropped() {
        let mut ring = EventFeedRing::new();
        let r0 = [blk(10, "A"), blk(9, "X")];
        let mut prev = after_announcement((10, "A"), &r0);

        let r1 = [blk(10, "B"), blk(9, "X")];
        derive_events(&mut ring, &mut prev, obs((10, "B"), &r1, &[], None));

        let events = ring.latest(usize::MAX);
        assert_eq!(events.len(), 1);
        match &events[0].kind {
            FeedEventKind::Reorg {
                height,
                header_id,
                depth,
                dropped_header_ids,
                ..
            } => {
                assert_eq!(*height, 10);
                assert_eq!(header_id, "B");
                assert_eq!(*depth, 1);
                assert_eq!(dropped_header_ids.as_slice(), ["A".to_string()]);
            }
            other => panic!("expected reorg, got {other:?}"),
        }
    }

    /// A reorg that ALSO advances the height surfaces as reorg + the
    /// replacement blocks — detectable because the committed tail shows a
    /// different id at our previous tip height.
    #[test]
    fn reorg_with_advance_emits_reorg_then_blocks() {
        let mut ring = EventFeedRing::new();
        let r0 = [blk(100, "aa")];
        let mut prev = after_announcement((100, "aa"), &r0);
        // chain replaced from 100 up: 100' + 101'
        let r1 = [blk(101, "b101"), blk(100, "a-prime")];
        derive_events(&mut ring, &mut prev, obs((101, "b101"), &r1, &[], None));
        assert_eq!(kinds(&ring), vec!["reorg:100", "block:101"]);
    }

    #[test]
    fn reorg_advance_with_replacement_lists_orphans_from_prev_recent() {
        let mut ring = EventFeedRing::new();
        let r0 = [blk(10, "A"), blk(9, "P")];
        let mut prev = after_announcement((10, "A"), &r0);

        let r1 = [blk(11, "C"), blk(10, "B"), blk(9, "P")];
        derive_events(&mut ring, &mut prev, obs((11, "C"), &r1, &[], None));

        let events = ring.latest(usize::MAX);
        assert_eq!(events.len(), 2);
        match &events[0].kind {
            FeedEventKind::Reorg {
                height,
                header_id,
                depth,
                dropped_header_ids,
                ..
            } => {
                assert_eq!(*height, 10);
                assert_eq!(header_id, "B");
                assert_eq!(*depth, 1);
                assert_eq!(dropped_header_ids.as_slice(), ["A".to_string()]);
            }
            other => panic!("expected reorg first, got {other:?}"),
        }
        assert_eq!(kinds(&ring), vec!["reorg:10", "block:11"]);
    }

    #[test]
    fn peer_key_tracks_the_displayed_ipv6_endpoint() {
        use std::net::{Ipv6Addr, SocketAddrV6};
        let endpoint =
            |flow, scope| SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9030, flow, scope));
        assert_eq!(peer_key(endpoint(0, 1)), peer_key(endpoint(42, 1)));
        assert_ne!(peer_key(endpoint(0, 1)), peer_key(endpoint(0, 2)));
        assert_eq!(
            peer_key(endpoint(42, 1)).to_string(),
            endpoint(42, 1).to_string()
        );
    }

    #[test]
    fn unchanged_tip_still_updates_a_repaired_tail() {
        let mut prev = FeedPrev::default();
        let mut ring = EventFeedRing::new();
        let complete = [blk(10, "X"), blk(9, "Y")];
        derive_events(
            &mut ring,
            &mut prev,
            obs((10, "X"), &complete[..1], &[], None),
        );
        assert_eq!(prev.recent.len(), 1);
        derive_events(&mut ring, &mut prev, obs((10, "X"), &complete, &[], None));
        assert_eq!(prev.recent, vec![(10, "X".to_owned()), (9, "Y".to_owned())]);
        derive_events(
            &mut ring,
            &mut prev,
            obs((10, "X"), &complete, &["192.0.2.1:9030"], None),
        );
        assert_eq!(kinds(&ring), ["peer+:192.0.2.1:9030"]);
    }
    /// Peer set diffs emit deterministically (sorted) and honor the cap.
    #[test]
    fn peer_diffs_sorted_and_capped() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        derive_events(
            &mut ring,
            &mut prev,
            obs((0, ""), &[], &["192.0.2.1:3", "192.0.2.1:1"], None),
        );
        assert!(kinds(&ring).is_empty(), "prime tick");
        // Port 3 drops. Port 10 sorts before port 2 on the wire.
        derive_events(
            &mut ring,
            &mut prev,
            obs(
                (0, ""),
                &[],
                &["192.0.2.1:1", "192.0.2.1:2", "192.0.2.1:10"],
                None,
            ),
        );
        assert_eq!(
            kinds(&ring),
            vec![
                "peer+:192.0.2.1:10",
                "peer+:192.0.2.1:2",
                "peer-:192.0.2.1:3"
            ]
        );
        // a churn burst beyond the cap emits exactly MAX_PEER_EVENTS_PER_TICK
        let many: Vec<String> = (0..40).map(|i| format!("192.0.2.2:{i}")).collect();
        let many_refs: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
        let before = ring.latest_seq();
        derive_events(&mut ring, &mut prev, obs((0, ""), &[], &many_refs, None));
        let emitted = (ring.latest_seq() - before) as usize;
        // 40 connects capped at 16, plus 3 disconnects
        assert_eq!(emitted, MAX_PEER_EVENTS_PER_TICK + 3);
    }

    /// Indexer transitions emit once per status change, never repeat.
    #[test]
    fn indexer_transition_emits_once() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        derive_events(
            &mut ring,
            &mut prev,
            obs((0, ""), &[], &[], Some(("syncing", None))),
        );
        derive_events(
            &mut ring,
            &mut prev,
            obs((0, ""), &[], &[], Some(("syncing", None))),
        );
        derive_events(
            &mut ring,
            &mut prev,
            obs((0, ""), &[], &[], Some(("caught_up", None))),
        );
        derive_events(
            &mut ring,
            &mut prev,
            obs((0, ""), &[], &[], Some(("caught_up", None))),
        );
        assert_eq!(kinds(&ring), vec!["index:caught_up"]);
    }

    /// Committed-tail lag safety: with the tip fed from the SAME source as
    /// the tail (the call-site contract), a tail that hasn't advanced yet
    /// cannot advance the cursor — the block event emits on the later tick
    /// instead of being lost.
    #[test]
    fn lagging_tail_defers_rather_than_losing_events() {
        let mut ring = EventFeedRing::new();
        let mut prev = FeedPrev::default();
        let r0 = [blk(100, "aa")];
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &r0, &[], None));
        // persist window: committed tail unchanged → observation unchanged
        derive_events(&mut ring, &mut prev, obs((100, "aa"), &r0, &[], None));
        assert!(kinds(&ring).is_empty());
        // commit lands: tail (and same-source tip) advance together
        let r1 = [blk(101, "bb"), blk(100, "aa")];
        derive_events(&mut ring, &mut prev, obs((101, "bb"), &r1, &[], None));
        assert_eq!(kinds(&ring), vec!["block:101"]);
    }
}
