//! Delivery tracker: request ownership, timeout, and reassignment.
//!
//! Per P2P protocol spec Section 11:
//! - Each RequestModifier is tagged with (peer_id, request_time, modifier_ids)
//! - Delivery timeout: 3s. Diverges from Scala's 10s `deliveryTimeout`
//!   deliberately (node-local policy, not consensus): combined with the
//!   sub-timeout head-of-line hedge it bounds block-body apply latency to a
//!   few seconds. 3s is generous for a body on a healthy peer; we do NOT go
//!   lower (large blocks / slow links need headroom, and an over-tight
//!   timeout causes false timeouts -> wasted re-requests + spurious
//!   NonDelivery penalties / body-streak increments).
//! - For a block section the 3s count from when the peer last sent section
//!   data, since it answers one request after another. After
//!   [`MAX_SECTION_WAIT`] another peer is asked in any case.
//! - On timeout: NonDelivery penalty **only when** no modifier has been
//!   accepted anywhere since the request (`requested_at >=
//!   last_modifier_got_time`); otherwise soft re-request. Then reassign.
//! - On duplicate delivery: ignore, no penalty
//! - On partial delivery: accept what arrived, re-request remainder
//! - Max in-flight requests per peer: 1200 (see [`MAX_IN_FLIGHT_PER_PEER`],
//!   sized for anchored multi-batch pipelining — see the const-level doc).
//!   Block sections have a smaller window that follows how fast the peer
//!   answers (see the `asked` module).
//! - Every answer to a request of ours is told apart from unsolicited data,
//!   however late it is ([`DeliveryTracker::owes`]).
//!
//! Per spec Section 9 (unsolicited modifier policy):
//! - status=Requested: accept
//! - status=Received (duplicate): ignore
//! - Not tracked: reject, +25 Spam penalty

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::peer::PeerId;
use crate::types::ModifierTypeId;

mod asked;
mod declines;
mod late;

use asked::Asked;
use late::{LateAllowances, LateState};

/// Identity of a tracked modifier: `(modifier type id, modifier id)`.
///
/// Every map in the tracker is keyed by both parts, so an id announced or
/// requested under one type never shadows, satisfies, or blocks a request
/// for the same id under another type.
pub type ModifierKey = (u8, [u8; 32]);

pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a peer may leave the few headers it announced unanswered before it
/// is asked for them once more. A peer can announce the block it mined a moment
/// before it can serve it, and leave a request in between unanswered.
pub const ASK_AGAIN_AFTER: Duration = Duration::from_millis(500);

/// More headers than this in one peer's requests are a download, not new
/// blocks.
const MAX_NEW_HEADERS: usize = 4;

/// Longest a block section stays with a peer that keeps sending others.
pub const MAX_SECTION_WAIT: Duration = Duration::from_secs(30);

/// Max in-flight modifier IDs per peer.
///
/// Sized at `3 × MAX_INV_OBJECTS (400)` to enable per-peer anchored
/// pipelining: with multiple anchored SyncInfos dispatched to the same
/// peer (each producing a 400-ID Inv + 400-header Modifier round trip),
/// a single peer can have up to 3 batches in flight simultaneously,
/// amortizing the RTT ceiling that bounded per-peer throughput at one
/// batch per RTT before the bump from 400 → 1200.
pub const MAX_IN_FLIGHT_PER_PEER: usize = 1200;
/// Max retry attempts per modifier before giving up.
pub const MAX_RETRIES: u8 = 3;
/// Max head-of-line hedge reassignments per request cycle before a section
/// falls through to the normal timeout/retry path. `reassign` resets the
/// inflight clock, so without this cap a section that no capable peer answers
/// could be re-hedged every tick and never reach `DELIVERY_TIMEOUT` — i.e.
/// never accrue a `NonDelivery` penalty / body-delivery-streak increment and
/// never get bucketed-redistributed, stalling block apply when the tip
/// reaches it. After the budget is spent the section stays with its current
/// owner until the normal timeout fires.
pub const MAX_HEDGES: u8 = 2;
/// Max entries in the received set before oldest entries are pruned.
/// 10,000 matches Scala's invalidation cache size [inherited].
const MAX_RECEIVED_ENTRIES: usize = 10_000;
/// How long a `recently_released` type-shadow may linger before the
/// `check_timeouts` sweep reclaims it. The shadow is only read while a
/// just-released id is being re-requested (the same tick it was created),
/// so any entry older than this is abandoned — a timed-out id that was
/// never retried (no eligible peer, or pruned in a reorg). Generous
/// relative to `DELIVERY_TIMEOUT` so nothing in active use is ever swept.
const RELEASED_SHADOW_TTL: Duration = Duration::from_secs(60);

/// Status of a modifier in the delivery pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModifierStatus {
    /// We've requested this modifier from a peer and are waiting for delivery.
    Requested,
    /// We've received this modifier (at least once).
    Received,
    /// No current request or retained receipt, including a released retry.
    Unknown,
    /// Reserved explicit failure status. Timeout/cancel exhaustion instead
    /// resets to Unknown so a later download round can try again.
    Failed,
}

/// What the caller should do with a received modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryAction {
    /// Accept and process the modifier.
    Accept,
    /// Ignore — duplicate delivery.
    Ignore,
    /// Reject — unsolicited modifier, penalize the sender.
    RejectSpam,
}

/// Result of cancelling a peer's requests.
#[derive(Debug)]
pub struct CancelResult {
    /// Modifiers that can be retried from a different peer.
    pub retryable: Vec<ModifierKey>,
    /// Modifiers that exhausted this retry cycle, now Unknown. A later
    /// download round can request them again.
    pub exhausted: Vec<ModifierKey>,
}

/// Result of checking for timed-out deliveries.
#[derive(Debug)]
pub struct TimeoutResult {
    /// Peer-scoped timed-out ids. Includes both re-requestable ids and
    /// exhausted hard timeouts (so the coordinator can still attribute
    /// the final NonDelivery penalty). Callers must exclude
    /// [`Self::exhausted`] from same-tick re-request.
    pub retryable: Vec<(PeerId, Vec<ModifierKey>)>,
    /// Modifier IDs that have exceeded MAX_RETRIES. Still present in
    /// [`Self::retryable`] for penalty attribution; not re-requested
    /// this tick. Status returns to Unknown (Scala parity).
    pub exhausted: Vec<ModifierKey>,
    /// Timed-out modifier IDs that should attract a NonDelivery penalty
    /// (and retry-count increment). Empty for "soft" timeouts where the
    /// node has received *some* modifier from anywhere since the request
    /// was issued — Scala `checkDelivery` connectivity gate
    /// (`ri.requestTime < lastModifierGotTime`). Includes the final
    /// exhausted attempt.
    pub penalize: HashSet<ModifierKey>,
}

/// A single in-flight request. The modifier type is part of the map key.
#[derive(Debug, Clone)]
struct InflightRequest {
    peer: PeerId,
    /// Changes on each new request, even to the same peer at the same instant.
    generation: u64,
    requested_at: Instant,
    /// HOL-hedge reassignments so far in this request cycle. Bounded by
    /// [`MAX_HEDGES`]; reset to 0 by a fresh `request` (re-entry after a
    /// timeout), not by `reassign`.
    hedge_count: u8,
    /// Whether the peer was asked a second time; see [`ASK_AGAIN_AFTER`].
    asked_again: bool,
}

/// Tracks modifier delivery state across all peers.
pub struct DeliveryTracker {
    /// Modifier ID → in-flight request (if currently requested).
    inflight: HashMap<ModifierKey, InflightRequest>,
    /// Bounded set of received modifier IDs. FIFO eviction at MAX_RECEIVED_ENTRIES.
    received_order: VecDeque<ModifierKey>,
    received_set: HashSet<ModifierKey>,
    /// Count of in-flight requests per peer.
    peer_inflight_count: HashMap<PeerId, usize>,
    /// Retry count per modifier ID. Incremented on each timeout/cancel.
    retry_count: HashMap<ModifierKey, u8>,
    /// Explicit failures (not populated by ordinary timeout/cancel exhaustion).
    failed: HashSet<ModifierKey>,
    /// Peers whose late delivery is still acceptable for a modifier.
    ///
    /// Timeout and HOL-reassignment remove a peer from the active owner slot,
    /// but the peer may still legally answer a request we sent earlier. Keep
    /// those peers here so useful late data is accepted instead of discarded
    /// as unsolicited spam.
    ///
    /// `check_timeouts` sweeps each allowance 60 s after it was granted, so
    /// abandoned ids do not accumulate (issue #245 / audit M-7), and the
    /// number kept is capped per peer and in total.
    late_acceptable: LateAllowances,
    /// Release time for modifiers whose `inflight` entry was removed by
    /// `check_timeouts` / `cancel_peer` and that may be re-requested.
    ///
    /// Value is `released_at`. Precise eviction drops an
    /// entry when the ID re-enters `inflight` (via `request`), when
    /// retries are exhausted, or when it is marked received (a late
    /// delivery accepted post-timeout). An id that times out and is then
    /// abandoned (never retried) has no such trigger, so the
    /// `check_timeouts` sweep reclaims any entry older than
    /// `RELEASED_SHADOW_TTL`. Either way the map cannot grow for the
    /// node's lifetime.
    recently_released: HashMap<ModifierKey, Instant>,
    /// Requests sent and not answered yet, by peer.
    asked: Asked,
    next_generation: u64,
    declines: declines::Declines,
    /// When the message being handled had arrived.
    arrived_at: Option<Instant>,
}

/// How long a request in flight has been waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waiting {
    pub peer: PeerId,
    /// Since the request, or since the peer last sent section data.
    pub quiet: Duration,
    /// Since the request.
    pub total: Duration,
}

impl DeliveryTracker {
    pub fn new() -> Self {
        Self {
            inflight: HashMap::new(),
            received_order: VecDeque::new(),
            received_set: HashSet::new(),
            peer_inflight_count: HashMap::new(),
            retry_count: HashMap::new(),
            recently_released: HashMap::new(),
            failed: HashSet::new(),
            late_acceptable: LateAllowances::default(),
            asked: Asked::default(),
            next_generation: 0,
            declines: declines::Declines::default(),
            arrived_at: None,
        }
    }

    /// Get the delivery status of a modifier.
    pub fn status(&self, modifier_type: u8, modifier_id: &[u8; 32]) -> ModifierStatus {
        let key = (modifier_type, *modifier_id);
        if self.inflight.contains_key(&key) {
            ModifierStatus::Requested
        } else if self.received_set.contains(&key) {
            ModifierStatus::Received
        } else if self.failed.contains(&key) {
            ModifierStatus::Failed
        } else {
            ModifierStatus::Unknown
        }
    }

    /// Determine what to do when a modifier arrives from a specific peer.
    /// Validates that the delivering peer is the one we requested from.
    /// A modifier delivered by the wrong peer, or under a type other than
    /// the one requested, is treated as unsolicited.
    pub fn on_received(
        &self,
        modifier_type: u8,
        modifier_id: &[u8; 32],
        from_peer: &PeerId,
    ) -> DeliveryAction {
        let key = (modifier_type, *modifier_id);
        match self.inflight.get(&key) {
            Some(req) if req.peer == *from_peer => return DeliveryAction::Accept,
            None if self.received_set.contains(&key) => return DeliveryAction::Ignore,
            _ => {}
        }
        // Not the current owner, but this peer may be answering a request we
        // sent before a timeout or reassignment. Accept it: a late valid
        // section is exactly what unblocks HOL stalls.
        match self.late_acceptable.state(&key, from_peer) {
            Some(LateState::Pending) => DeliveryAction::Accept,
            Some(LateState::Answered) => DeliveryAction::Ignore,
            // An answer that comes later still. A section is taken, since
            // nobody delivered it so far; headers and transactions are asked
            // for again elsewhere.
            None if self.asked.owes(from_peer, &key) => {
                if ModifierTypeId::is_block_body_section(modifier_type) {
                    DeliveryAction::Accept
                } else {
                    DeliveryAction::Ignore
                }
            }
            None => DeliveryAction::RejectSpam,
        }
    }

    /// Whether `peer` was asked for this modifier and has not answered yet,
    /// even if the request timed out, went to another peer or was satisfied.
    pub fn owes(&self, modifier_type: u8, modifier_id: &[u8; 32], peer: &PeerId) -> bool {
        self.asked.owes(peer, &(modifier_type, *modifier_id))
    }

    /// `peer` sent something under this id, valid or not. Ends one request to
    /// it; what it sends for the id beyond that nobody asked for. Call it once
    /// per received modifier, after [`Self::on_received`] was consulted.
    pub fn note_answer(
        &mut self,
        modifier_type: u8,
        modifier_id: &[u8; 32],
        peer: &PeerId,
        now: Instant,
    ) {
        let arrived = self.arrived_at.map_or(now, |at| at.min(now));
        self.asked
            .answered(peer, &(modifier_type, *modifier_id), arrived, now);
    }

    /// When the message had arrived whose modifiers are noted next; `None`
    /// for one that is handled as it comes.
    pub fn set_arrived_at(&mut self, at: Option<Instant>) {
        self.arrived_at = at;
    }

    /// Bytes arrived from `peer`. While waiting for sections, this counts
    /// as progress even before a complete answer can be identified.
    pub fn note_progress(&mut self, peer: &PeerId, now: Instant) {
        self.asked.note_progress(peer, now);
    }

    /// A best-chain section timed out at the processed-message cutoff.
    /// Count quiet windows up to `cutoff` and start any scheduling pause
    /// at `now`, so time queued locally cannot consume the pause.
    pub fn note_section_timeout(&mut self, peer: &PeerId, cutoff: Instant, now: Instant) {
        self.asked.note_section_timeout(peer, cutoff, now);
    }

    /// Prefer other peers for fresh batches for one delivery interval
    /// after repeated quiet timeouts, or until section data arrives.
    pub fn sections_paused(&self, peer: &PeerId, now: Instant) -> bool {
        self.asked.sections_paused(peer, now)
    }

    /// Learn the size of a section a peer sent.
    pub fn note_section_size(&mut self, modifier_type: u8, bytes: usize) {
        self.asked.note_size(modifier_type, bytes);
    }

    /// Block sections of this type `peer` may be asked for now.
    pub fn section_room(&self, peer: &PeerId, modifier_type: u8) -> usize {
        self.asked
            .section_room(peer, modifier_type)
            .min(self.available_slots(peer))
    }

    /// Whether `peer` could be asked for more block sections than it is about
    /// to send.
    pub fn is_half_idle(&self, peer: &PeerId) -> bool {
        self.asked.is_half_idle(peer)
    }

    /// Most ids of this type to put into one request message.
    pub fn per_request(&self, modifier_type: u8) -> usize {
        self.asked.per_request(modifier_type)
    }

    /// Whether a section can be asked of `peer`: it has room and is not about
    /// to send it already.
    pub fn may_ask(&self, modifier_type: u8, modifier_id: &[u8; 32], peer: &PeerId) -> bool {
        self.section_room(peer, modifier_type) > 0
            && !self.asked.waits_for(peer, &(modifier_type, *modifier_id))
    }

    /// Whether `peer` owes us `modifier_id` under a type other than
    /// `modifier_type` — i.e. a delivery arrived carrying the wrong type for
    /// an id we did ask this peer for. Lets the caller tell a mistyped answer
    /// apart from an unsolicited one.
    pub fn requested_under_other_type(
        &self,
        modifier_type: u8,
        modifier_id: &[u8; 32],
        peer: &PeerId,
    ) -> bool {
        use crate::types::ModifierTypeId as T;
        [
            T::Header,
            T::BlockTransactions,
            T::ADProofs,
            T::Extension,
            T::Transaction,
        ]
        .into_iter()
        .map(T::as_byte)
        .filter(|t| *t != modifier_type)
        .any(|t| {
            self.inflight
                .get(&(t, *modifier_id))
                .is_some_and(|req| req.peer == *peer)
        })
    }

    /// Register a request: we've sent RequestModifier for these IDs to this peer.
    /// Returns the IDs to send (skipping already-requested, already-received, or
    /// failed ones, and respecting per-peer limits). A section the peer was asked
    /// for before and is still about to send becomes its request again, but is not
    /// returned.
    pub fn request(
        &mut self,
        peer: PeerId,
        modifier_type: u8,
        modifier_ids: &[[u8; 32]],
        now: Instant,
    ) -> Vec<[u8; 32]> {
        self.request_inner(peer, modifier_type, modifier_ids, now, false)
    }

    /// Register a request that is allowed to retry IDs previously marked
    /// failed. This is used only for header parent-walk recovery: those
    /// parents are a liveness dependency, and later peers may be able to
    /// provide them after earlier peers exhausted retries.
    pub fn request_allow_failed(
        &mut self,
        peer: PeerId,
        modifier_type: u8,
        modifier_ids: &[[u8; 32]],
        now: Instant,
    ) -> Vec<[u8; 32]> {
        self.request_inner(peer, modifier_type, modifier_ids, now, true)
    }

    fn request_inner(
        &mut self,
        peer: PeerId,
        modifier_type: u8,
        modifier_ids: &[[u8; 32]],
        now: Instant,
        allow_failed: bool,
    ) -> Vec<[u8; 32]> {
        let is_section = ModifierTypeId::is_block_body_section(modifier_type);
        let available = if is_section {
            self.section_room(&peer, modifier_type)
        } else {
            self.available_slots(&peer)
        };

        let mut registered = Vec::new();
        let mut taken = 0;
        for id in modifier_ids {
            if taken >= available {
                break;
            }
            // Skip if already requested or received. Failed IDs are skipped
            // for ordinary requests but can be explicitly revived by recovery
            // paths that need to make forward progress.
            let key = (modifier_type, *id);
            if self.inflight.contains_key(&key)
                || self.received_set.contains(&key)
                || self.declines.cooling(&key, now)
                || (!allow_failed && self.failed.contains(&key))
            {
                continue;
            }
            // A section the peer is about to send already is its to deliver
            // again, without another request.
            let on_its_way = is_section && self.asked.waits_for(&peer, &key);
            if allow_failed && self.failed.remove(&key) {
                self.retry_count.remove(&key);
            }
            // Re-entering inflight clears any stale recently-released
            // record — the live entry below is now authoritative.
            self.recently_released.remove(&key);
            self.next_generation = self.next_generation.wrapping_add(1);
            let generation = if on_its_way {
                self.declines
                    .pending_generation(&peer, &key, &self.asked)
                    .unwrap_or(self.next_generation)
            } else {
                self.next_generation
            };
            self.inflight.insert(
                key,
                InflightRequest {
                    peer,
                    generation,
                    requested_at: now,
                    hedge_count: 0,
                    asked_again: false,
                },
            );
            taken += 1;
            if !on_its_way {
                registered.push(*id);
            }
        }

        if taken > 0 {
            *self.peer_inflight_count.entry(peer).or_insert(0) += taken;
        }
        if !registered.is_empty() {
            self.note_sent(peer, modifier_type, &registered, now);
        }
        registered
    }

    /// The request for `ids` was handed to `peer`'s connection at `now`. Time
    /// before that does not count as waiting.
    pub fn note_sent_at(
        &mut self,
        modifier_type: u8,
        ids: &[[u8; 32]],
        peer: &PeerId,
        now: Instant,
    ) {
        for id in ids {
            let key = (modifier_type, *id);
            if let Some(req) = self.inflight.get_mut(&key).filter(|r| r.peer == *peer) {
                req.requested_at = req.requested_at.max(now);
            }
            self.asked.sent_at(peer, &key, now);
        }
    }

    /// Sections requested or reassigned one by one go to `peer` in one message,
    /// after those sent so far. A peer answers message by message, so this
    /// decides what an answer says about the sections still missing.
    pub fn note_one_message(&mut self, modifier_type: u8, ids: &[[u8; 32]], peer: &PeerId) {
        let keys: Vec<ModifierKey> = ids.iter().map(|id| (modifier_type, *id)).collect();
        self.asked.sent_together(peer, &keys);
    }

    fn note_sent(&mut self, peer: PeerId, modifier_type: u8, ids: &[[u8; 32]], now: Instant) {
        let keys: Vec<ModifierKey> = ids.iter().map(|id| (modifier_type, *id)).collect();
        self.asked.sent(peer, &keys, now);
    }

    /// Mark a modifier as successfully received. Removes from inflight.
    /// Evicts oldest entry if the received set exceeds MAX_RECEIVED_ENTRIES.
    pub fn mark_received(&mut self, modifier_type: u8, modifier_id: &[u8; 32]) {
        let key = (modifier_type, *modifier_id);
        self.declines.cooldown.remove(&key);
        if let Some(req) = self.inflight.remove(&key) {
            if let Some(count) = self.peer_inflight_count.get_mut(&req.peer) {
                *count = count.saturating_sub(1);
            }
        }
        self.late_acceptable.forget_key(&key);
        self.failed.remove(&key);
        self.retry_count.remove(&key);
        // A modifier can reach `received` via a late delivery accepted
        // after it timed out — in which case it still carries a
        // `recently_released` record. Receiving is terminal (it is
        // never re-requested, re-timed-out, or exhausted), so evict the
        // shadow here or it would never leave.
        self.recently_released.remove(&key);
        if self.received_set.insert(key) {
            self.received_order.push_back(key);
            // FIFO eviction when over capacity.
            while self.received_order.len() > MAX_RECEIVED_ENTRIES {
                if let Some(old) = self.received_order.pop_front() {
                    self.received_set.remove(&old);
                }
            }
        }
    }

    /// Forget a previously received modifier so it can be requested again.
    ///
    /// This is intentionally narrower than a general status reset: it is used
    /// when a higher layer decides not to retain a received payload after all
    /// (for example, a far-ahead orphan header during IBD). If the bytes are
    /// dropped, keeping `Received` would make future legitimate `Inv`s skip the
    /// modifier and could strand header sync at that height.
    pub fn forget_received(&mut self, modifier_type: u8, modifier_id: &[u8; 32]) -> bool {
        let key = (modifier_type, *modifier_id);
        let removed = self.received_set.remove(&key);
        if removed {
            self.received_order.retain(|k| *k != key);
        }
        removed
    }

    /// `peer` answered a request, but the answer did not complete it (its copy
    /// failed, or could not be used now). Ends that peer's part only: a
    /// request in flight to another peer stays, and so do other peers' late
    /// allowances. The modifier can be requested again.
    pub fn release_answered(
        &mut self,
        modifier_type: u8,
        modifier_id: &[u8; 32],
        peer: &PeerId,
        now: Instant,
    ) {
        let key = (modifier_type, *modifier_id);
        self.release_owner(&key, peer);
        self.late_acceptable.answered(key, *peer, now);
    }

    fn release_owner(&mut self, key: &ModifierKey, peer: &PeerId) {
        if self.inflight.get(key).is_some_and(|req| req.peer == *peer) {
            self.inflight.remove(key);
            if let Some(count) = self.peer_inflight_count.get_mut(peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.peer_inflight_count.remove(peer);
                }
            }
        }
    }

    /// Whether `peer` answered for this modifier recently without completing
    /// the request (see [`Self::release_answered`]).
    pub fn answered_recently(
        &self,
        modifier_type: u8,
        modifier_id: &[u8; 32],
        peer: &PeerId,
    ) -> bool {
        self.late_acceptable
            .state(&(modifier_type, *modifier_id), peer)
            == Some(LateState::Answered)
    }

    /// Whether `peer` was asked for this modifier recently, including a
    /// request still in flight to it.
    pub fn asked_recently(&self, modifier_type: u8, modifier_id: &[u8; 32], peer: &PeerId) -> bool {
        let key = (modifier_type, *modifier_id);
        self.inflight.get(&key).is_some_and(|req| req.peer == *peer)
            || self.late_acceptable.state(&key, peer).is_some()
    }

    /// How many peers were asked for this modifier recently without
    /// completing the request, not counting one it is in flight to.
    pub fn recent_misses(&self, modifier_type: u8, modifier_id: &[u8; 32]) -> usize {
        self.late_acceptable.holders(&(modifier_type, *modifier_id))
    }

    /// Fully forget a modifier that just timed out, dropping every
    /// residual tracking record so it is neither re-requested nor
    /// remembered.
    ///
    /// By the time `check_timeouts` returns, the `inflight` entry is
    /// already gone (it was moved into the `recently_released` type
    /// shadow and a `retry_count` bump). This clears those leftovers,
    /// returning the modifier to `Unknown` status — but DELIBERATELY
    /// leaves the `late_acceptable` allowance that `check_timeouts`
    /// recorded (`LateAllowances::grant`) in place: a tx the peer was slow
    /// on may still arrive, and that late delivery must be ACCEPTED, not
    /// `RejectSpam`-penalized — penalizing it would defeat the very
    /// "no reason to penalize" goal of forgetting. `mark_received` clears
    /// the allowance when the tx actually arrives. (Leaving it matches
    /// how block sections already behave; the entry is otherwise dropped
    /// on arrival, 60 s later, or when a cap is reached.)
    ///
    /// As in Scala's `checkDelivery`, a timed-out transaction costs the peer
    /// nothing: it may legitimately have left that peer's mempool
    /// (ErgoNodeViewSynchronizer.scala, "no reason to penalize"). The
    /// coordinator then asks another peer that announced it, if any.
    pub fn forget_timed_out(&mut self, key: &ModifierKey) {
        self.recently_released.remove(key);
        self.retry_count.remove(key);
    }

    /// The headers to ask their peers for a second time, by peer: the few new
    /// ones a peer has left unanswered for [`ASK_AGAIN_AFTER`]. The first request
    /// stays the one that times out.
    pub fn headers_to_ask_again(&mut self, now: Instant) -> Vec<(PeerId, Vec<[u8; 32]>)> {
        let header = ModifierTypeId::Header.as_byte();
        let mut due: HashMap<PeerId, (usize, Vec<[u8; 32]>)> = HashMap::new();
        for ((_, id), req) in self.inflight.iter().filter(|((t, _), _)| *t == header) {
            let (asked, ids) = due.entry(req.peer).or_default();
            *asked += 1;
            if !req.asked_again
                && now.saturating_duration_since(req.requested_at) >= ASK_AGAIN_AFTER
                && ids.len() < MAX_NEW_HEADERS
            {
                ids.push(*id);
            }
        }
        due.retain(|_, (asked, ids)| *asked <= MAX_NEW_HEADERS && !ids.is_empty());
        let mut again = Vec::with_capacity(due.len());
        for (peer, (_, ids)) in due {
            for id in &ids {
                if let Some(req) = self.inflight.get_mut(&(header, *id)) {
                    req.asked_again = true;
                }
            }
            self.note_sent(peer, header, &ids, now);
            again.push((peer, ids));
        }
        again
    }

    /// Whether a request has waited too long, and whether nothing is to be
    /// expected of the peer any more.
    fn overdue(&self, key: &ModifierKey, req: &InflightRequest, now: Instant) -> Option<bool> {
        let total = now.saturating_duration_since(req.requested_at);
        if !ModifierTypeId::is_block_body_section(key.0) {
            return (total > DELIVERY_TIMEOUT).then_some(true);
        }
        if !self.asked.waits_for(&req.peer, key) || self.quiet_for(req, now) > DELIVERY_TIMEOUT {
            return Some(true);
        }
        (total > MAX_SECTION_WAIT).then_some(false)
    }

    fn quiet_for(&self, req: &InflightRequest, now: Instant) -> Duration {
        let since = self
            .asked
            .progress(&req.peer)
            .map_or(req.requested_at, |at| at.max(req.requested_at));
        now.saturating_duration_since(since)
    }

    /// Check for timed-out requests. Returns a `TimeoutResult` with:
    /// - `retryable`: (peer, ids) that can be re-requested from a different peer
    /// - `exhausted`: ids that reached MAX_RETRIES and returned to Unknown
    /// - `penalize`: ids whose timeout should attract NonDelivery
    ///
    /// `last_modifier_got_time` gates retry-count increments and the
    /// `penalize` set (Scala `checkDelivery`,
    /// ErgoNodeViewSynchronizer.scala:1258-1264): when the node has
    /// accepted any modifier *after* the request was issued
    /// (`requested_at < last_got`), the slow peer is re-requested
    /// without a penalty or retry bump — connectivity is demonstrably
    /// fine elsewhere. Pass `None` when no modifier has ever been
    /// accepted (every timeout penalizes).
    pub fn check_timeouts(&mut self, now: Instant) -> TimeoutResult {
        self.check_timeouts_gated(now, None)
    }

    /// Gated variant of [`Self::check_timeouts`]. See that method for
    /// the `last_modifier_got_time` semantics.
    pub fn check_timeouts_gated(
        &mut self,
        now: Instant,
        last_modifier_got_time: Option<Instant>,
    ) -> TimeoutResult {
        let mut by_peer: HashMap<PeerId, Vec<(ModifierKey, Instant)>> = HashMap::new();
        let mut to_remove = Vec::new();

        for (id, req) in &self.inflight {
            if let Some(give_up) = self.overdue(id, req, now) {
                by_peer
                    .entry(req.peer)
                    .or_default()
                    .push((*id, req.requested_at));
                to_remove.push((*id, give_up));
            }
        }

        for (id, give_up) in &to_remove {
            if let Some(req) = self.inflight.remove(id) {
                if *give_up {
                    self.asked.give_up(&req.peer, id);
                }
                self.late_acceptable.grant(*id, req.peer, now);
                self.recently_released.insert(*id, now);
                if let Some(count) = self.peer_inflight_count.get_mut(&req.peer) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.peer_inflight_count.remove(&req.peer);
                    }
                }
            }
        }

        // Increment retry counts (when penalizing) and partition into
        // retryable vs exhausted.
        //
        // Scala parity (CheckDelivery handler in
        // ErgoNodeViewSynchronizer.scala:1278-1289): when
        // `checksDone >= maxDeliveryChecks` for non-header block
        // sections, Scala calls `setUnknown` and lets the next
        // CheckModifiersToDownload pick a fresh peer. There is NO
        // permanent "failed" state for block sections.
        //
        // We mirror that: at MAX_RETRIES, reset retry_count and drop
        // the recently-released stash. The id transitions to
        // ModifierStatus::Unknown and the bucketed request loop
        // picks a fresh peer next tick. The `exhausted` return
        // remains for caller logging — but the id is NOT inserted
        // into `self.failed`, so future `delivery.request` calls
        // will accept it without needing the `request_allow_failed`
        // workaround.
        let mut retryable: HashMap<PeerId, Vec<ModifierKey>> = HashMap::new();
        let mut exhausted = Vec::new();
        let mut penalize = HashSet::new();

        for (peer, ids) in by_peer {
            for (id, requested_at) in ids {
                // Scala: `ri.requestTime < lastModifierGotTime` → soft
                // (no penalty, checks unchanged). Otherwise hard.
                let hard = match last_modifier_got_time {
                    None => true,
                    Some(last_got) => requested_at >= last_got,
                };
                if hard {
                    penalize.insert(id);
                    let count = self.retry_count.entry(id).or_insert(0);
                    *count += 1;
                    if *count >= MAX_RETRIES {
                        // Clear retry bookkeeping. The typed key
                        // stays in the peer-scoped `retryable` bucket
                        // so the coordinator can still emit the final
                        // NonDelivery / delivery-streak outcome.
                        // The id also stays in the peer-scoped
                        // `retryable` bucket below for that penalty
                        // pass; the coordinator excludes `exhausted`
                        // from same-tick re-request. Not inserted
                        // into `self.failed` — Scala-parity Unknown.
                        self.retry_count.remove(&id);
                        exhausted.push(id);
                    }
                }
                // Peer-scoped for both soft re-request and hard
                // penalty attribution (including the final exhausted
                // attempt). Exhausted ids are filtered out of
                // re-request by the coordinator.
                retryable.entry(peer).or_default().push(id);
            }
        }

        // Sweep abandoned shadows: any released-type entry older than the
        // TTL was never re-requested (no eligible peer, or pruned in a
        // reorg). Entries created this tick are age-0, so the working set
        // the coordinator is about to re-request is never touched.
        self.recently_released
            .retain(|_, released_at| now.duration_since(*released_at) < RELEASED_SHADOW_TTL);
        // Retry counts belong to the live request or its short retry window.
        // Reclaim abandoned first/second attempts together with their type
        // shadows; retaining only the hidden count would leak per-id history.
        self.retry_count.retain(|id, _| {
            self.inflight.contains_key(id) || self.recently_released.contains_key(id)
        });
        // Issue #245 / audit M-7: sweep stale late-delivery allowances —
        // abandoned IDs previously kept their entries for the node's
        // lifetime.
        self.late_acceptable.sweep(now);
        self.asked.sweep(now);
        self.declines.sweep(&self.inflight, &self.asked, now);

        TimeoutResult {
            retryable: retryable.into_iter().collect(),
            exhausted,
            penalize,
        }
    }

    /// Cancel all inflight requests for a peer (e.g., on disconnect).
    /// Increments retry count for each cancelled modifier. Returns two
    /// lists: retryable IDs (can be reassigned) and exhausted IDs (Unknown).
    pub fn cancel_peer(&mut self, peer: &PeerId, now: Instant) -> CancelResult {
        // Peer teardown revokes only that peer's eligibility, including
        // allowances where it was merely a hedge. Other asked peers may still
        // answer while a primary request is being rerouted.
        self.late_acceptable.forget_peer(peer);
        self.asked.forget_peer(peer);
        self.forget_section_tags(peer);
        // Capture (id, type) BEFORE removing inflight entries — the
        // retry-bucket classifier consults `recently_released` after
        // this loop, so the type must be stashed BEFORE the inflight
        // entry disappears.
        let cancelled: Vec<ModifierKey> = self
            .inflight
            .iter()
            .filter(|(_, req)| req.peer == *peer)
            .map(|(key, _)| *key)
            .collect();
        for key in &cancelled {
            self.inflight.remove(key);
            self.recently_released.insert(*key, now);
        }
        self.peer_inflight_count.remove(peer);

        let mut retryable = Vec::new();
        let mut exhausted = Vec::new();
        for id in cancelled {
            let count = self.retry_count.entry(id).or_insert(0);
            *count += 1;
            if *count >= MAX_RETRIES {
                // Scala-parity (CheckDelivery handler at
                // ErgoNodeViewSynchronizer.scala:1287): max retries
                // for non-header sections → setUnknown, NOT
                // permanent failure. Section is eligible for
                // re-request by the next CheckModifiersToDownload.
                self.retry_count.remove(&id);
                self.recently_released.remove(&id);
                exhausted.push(id);
            } else {
                retryable.push(id);
            }
        }
        CancelResult {
            retryable,
            exhausted,
        }
    }

    /// How long an in-flight section has been waited for, else None. Used by
    /// the HOL hedge path. A section its owner will not send any more counts
    /// as waiting forever.
    pub fn waiting(&self, modifier_type: u8, id: &[u8; 32], now: Instant) -> Option<Waiting> {
        let key = (modifier_type, *id);
        self.inflight.get(&key).map(|req| Waiting {
            peer: req.peer,
            quiet: if self.asked.waits_for(&req.peer, &key) {
                self.quiet_for(req, now)
            } else {
                Duration::MAX
            },
            total: now.saturating_duration_since(req.requested_at),
        })
    }

    /// Returns (how long inflight, current owner peer) if the ID is in-flight,
    /// else None.
    pub fn inflight_age(
        &self,
        modifier_type: u8,
        id: &[u8; 32],
        now: Instant,
    ) -> Option<(Duration, PeerId)> {
        self.inflight
            .get(&(modifier_type, *id))
            .map(|req| (now.duration_since(req.requested_at), req.peer))
    }

    /// Early-reassign an in-flight section ID to a new peer without
    /// incrementing the retry count (not a timeout — original peer was
    /// slow, not necessarily faulty). The old peer remains acceptable
    /// for a late delivery, so useful data is not discarded just because
    /// the hedge raced it.
    ///
    /// Returns `true` if the reassignment happened, `false` if the ID
    /// was not in-flight or `new_peer` is the same as the current owner.
    pub fn reassign(
        &mut self,
        modifier_type: u8,
        id: &[u8; 32],
        new_peer: PeerId,
        now: Instant,
    ) -> bool {
        let key = (modifier_type, *id);
        let can_ask = if ModifierTypeId::is_block_body_section(modifier_type) {
            self.may_ask(modifier_type, id, &new_peer)
        } else {
            self.available_slots(&new_peer) > 0
        };
        if !can_ask || self.declines.cooling(&key, now) {
            return false;
        }
        if let Some(req) = self.inflight.get_mut(&key) {
            if req.peer == new_peer {
                return false;
            }
            if req.hedge_count >= MAX_HEDGES {
                // Hedge budget spent — leave the section with its current
                // owner so its inflight clock reaches DELIVERY_TIMEOUT and the
                // normal timeout/retry/degradation path takes over instead of
                // re-hedging forever.
                return false;
            }
            req.hedge_count += 1;
            self.next_generation = self.next_generation.wrapping_add(1);
            req.generation = self.next_generation;
            let old_peer = req.peer;
            req.peer = new_peer;
            req.requested_at = now;
            if let Some(count) = self.peer_inflight_count.get_mut(&old_peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.peer_inflight_count.remove(&old_peer);
                }
            }
            *self.peer_inflight_count.entry(new_peer).or_insert(0) += 1;
            self.late_acceptable.grant(key, old_peer, now);
            self.note_sent(new_peer, modifier_type, &[*id], now);
            true
        } else {
            false
        }
    }

    /// **Hedged delivery registration.** After sending
    /// `RequestModifier` to a primary peer for an ID, the caller may
    /// also send the same `RequestModifier` to additional hedge peers
    /// and register them here. Hedge peers' responses arrive via the
    /// `late_delivery_allowed` path → `DeliveryAction::Accept`.
    /// First valid delivery wins; subsequent arrivals are
    /// `Ignore` (not `RejectSpam`) because `mark_received`
    /// clears the `late_acceptable` set.
    ///
    /// **Semantics vs `cancel_peer` / the allowance granted on timeout:**
    /// the timeout and reassignment paths grant an allowance for "after a
    /// timeout/reassignment, peer X is still accepted as a late
    /// answerer". This proactive variant is the hedged-request
    /// case — peer X never timed out; we asked them concurrently
    /// with a primary as a race-for-fastest-delivery strategy.
    /// Both populate the same `late_acceptable` map; the receive
    /// path treats them identically.
    pub fn register_hedge_peers(
        &mut self,
        modifier_type: u8,
        ids: &[[u8; 32]],
        peers: &[PeerId],
        now: Instant,
    ) {
        for id in ids {
            for &peer in peers {
                self.late_acceptable.grant((modifier_type, *id), peer, now);
            }
        }
        for &peer in peers {
            self.note_sent(peer, modifier_type, ids, now);
        }
    }

    /// Test-only: force a modifier back to Unknown, bypassing the
    /// timeout/disconnect paths. Used by coordinator rotation tests
    /// that need to observe successive request_missing_sections calls
    /// against the same pending set without simulating timeouts.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn test_reset_status(&mut self, modifier_type: u8, modifier_id: &[u8; 32]) {
        let key = (modifier_type, *modifier_id);
        if let Some(info) = self.inflight.remove(&key) {
            if let Some(count) = self.peer_inflight_count.get_mut(&info.peer) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.peer_inflight_count.remove(&info.peer);
                }
            }
            self.asked.give_up(&info.peer, &key);
        }
        self.late_acceptable.forget_key(&key);
    }

    /// How many in-flight requests for a given peer.
    pub fn inflight_count(&self, peer: &PeerId) -> usize {
        self.peer_inflight_count.get(peer).copied().unwrap_or(0)
    }

    /// Whether a peer has capacity for more requests.
    pub fn peer_has_capacity(&self, peer: &PeerId) -> bool {
        self.inflight_count(peer) < MAX_IN_FLIGHT_PER_PEER
    }

    /// Free slots for the given peer (`MAX_IN_FLIGHT_PER_PEER` minus
    /// current in-flight count). Used by the coordinator to balance
    /// section types across each peer's actual remaining budget rather
    /// than a static cap.
    pub fn available_slots(&self, peer: &PeerId) -> usize {
        MAX_IN_FLIGHT_PER_PEER.saturating_sub(self.inflight_count(peer))
    }

    /// Observability accessor: number of modifier IDs in the
    /// received-set dedupe ring (capped at MAX_RECEIVED_ENTRIES).
    pub fn received_set_len(&self) -> usize {
        self.received_set.len()
    }

    pub fn total_inflight(&self) -> usize {
        self.inflight.len()
    }

    /// Number of modifier ids currently recorded as received. Capped
    /// at `MAX_RECEIVED_ENTRIES` by the dedupe ring's eviction policy,
    /// so this saturates rather than monotonically growing on a long-
    /// lived node. Aliased to `received_set_len` for code that reads
    /// it semantically as a counter rather than a ring length.
    pub fn received_count(&self) -> usize {
        self.received_set.len()
    }

    /// Number of modifier ids in the persistent-failed set —
    /// modifiers that have exhausted their retry budget and won't be
    /// re-requested. Bounded by retry churn (entries only land here
    /// after the retry-count helper exceeds the cap). Drives the
    /// `failed` counter on `/peers/trackInfo`.
    pub fn failed_count(&self) -> usize {
        self.failed.len()
    }

    /// Whether the aggregate in-flight count has dropped below
    /// `watermark`. Used by the executor to trigger an early refill of
    /// section requests without waiting for the next sync tick.
    pub fn below_drain_watermark(&self, watermark: usize) -> bool {
        self.total_inflight() < watermark
    }
}

impl Default for DeliveryTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod asked_tests;
#[cfg(test)]
mod tests;

/// Point-in-time sizes for operator gauges (audit #257): each counter maps
/// to a known bounded-memory lever or a leak indicator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryGauges {
    /// Modifier ids with an outstanding request.
    pub inflight: usize,
    /// Peers currently owning at least one in-flight request.
    pub peers_with_inflight: usize,
    /// Recently-received id FIFO (duplicate-suppression window).
    pub received_set: usize,
    /// Modifier ids with a late-delivery record (the M-7 leak indicator).
    pub late_acceptable: usize,
    /// Released-shadow TTL entries.
    pub recently_released: usize,
    /// Requests sent whose answer has not arrived.
    pub unanswered: usize,
}

impl DeliveryTracker {
    /// Snapshot the bounded-memory-relevant sizes. O(1) per field except
    /// `peer_inflight_count`, which is a map fold — cheap at the observed
    /// peer counts, called once per gauge interval only.
    pub fn gauges(&self) -> DeliveryGauges {
        DeliveryGauges {
            inflight: self.inflight.len(),
            peers_with_inflight: self.peer_inflight_count.len(),
            received_set: self.received_set.len(),
            late_acceptable: self.late_acceptable.ids(),
            recently_released: self.recently_released.len(),
            unanswered: self.asked.total(),
        }
    }
}
