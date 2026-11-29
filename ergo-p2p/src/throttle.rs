//! Per-peer throughput limiter.
//!
//! Caps each peer at **1000 msgs/sec and 2 MB/sec**, measured over a
//! 10-second sliding window. This module is the single source of
//! truth; callers (peer_loop on the read side) consult it before
//! admitting a frame.
//!
//! The byte cap is the real resource bound; the message cap only
//! guards against tiny-frame floods and must sit ABOVE the burst
//! rates a healthy Scala peer produces.
//!
//! The byte cap must not be allowed to drop a *solicited* delivery (the
//! message cap stays fully active; only `LimiterVerdict::ByteRateExceeded`
//! is waived for admitted frames). Dropping a
//! `Modifier` frame carrying a body we requested is self-harm: our own
//! delivery checker then times the request out and charges the honest holder a
//! `NonDelivery` penalty plus a body-delivery-streak failure, ejecting the very
//! peer that was serving us. The caller admits those frames over the byte cap
//! and records them via [`ThroughputLimiter::record_admitted_over_cap`]; see
//! `ergo-node`'s `messaging::dispatch::handle_message`. Scala's delivery checker
//! re-requests every non-delivered modifier as a single-id
//! `RequestModifier`, rescheduled in synchronized bursts (hundreds
//! of frames inside one second), on top of 1/s SyncInfo and Inv
//! ping-pong. The 2026-07-04 testnet stall showed a 100 msg/sec cap
//! starves exactly those recovery bursts: requests drop → nothing
//! delivers → the peer re-requests harder → permanent starvation of
//! the only body-holding link. The Scala reference node has no
//! inbound message-rate limit at all.
//!
//! The limiter is pure state — no I/O, no async — and takes `now` as
//! a parameter so tests drive it deterministically. Production passes
//! `Instant::now()`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Configuration. Defaults to 1000 msg/sec and 2 MB/sec averaged over a
/// 10-second window.
#[derive(Debug, Clone, Copy)]
pub struct ThroughputLimits {
    /// Sliding-window length the limiter measures over.
    pub window: Duration,
    /// Maximum messages the peer may send per `window`.
    pub max_msgs_per_window: u32,
    /// Maximum bytes the peer may send per `window`.
    pub max_bytes_per_window: u64,
}

/// Budget for modifier bytes served to one peer in answer to its
/// `RequestModifier`s: 200 MB per 10 s (20 MB/s), far above what an honest
/// downloader pulls from a single peer. Requests past the budget are left
/// unanswered; the requester's own delivery timeout moves it to another
/// peer. Node-wide work and byte caps below apply in addition to this per-peer
/// budget.
pub const SERVE_LIMITS: ThroughputLimits = ThroughputLimits {
    window: Duration::from_secs(10),
    max_msgs_per_window: u32::MAX,
    max_bytes_per_window: 200_000_000,
};

/// Aggregate outbound modifier bytes allowed across all peers in one window.
/// This sits above the per-peer cap so one peer can still use its full budget
/// without preventing every other peer from making progress.
pub const MAX_AGGREGATE_SERVE_BYTES_PER_WINDOW: u64 = 4 * SERVE_LIMITS.max_bytes_per_window;

/// Aggregate number of requested modifier IDs processed across all peers and
/// `RequestModifier` messages in one window, counted per requested ID.
pub const MAX_AGGREGATE_SERVE_WORK_PER_WINDOW: u32 = 100_000;

/// Hard ceiling on retained aggregate-budget events. Production emits at most
/// one work event and one byte event per admitted request; coalescing at the
/// ceiling keeps the queue bounded even for direct library callers.
const MAX_AGGREGATE_SERVE_EVENTS: usize = 2 * MAX_AGGREGATE_SERVE_WORK_PER_WINDOW as usize;

impl Default for ThroughputLimits {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(10),
            max_msgs_per_window: 10_000,      // 1000 msg/sec × 10s
            max_bytes_per_window: 20_000_000, // 2 MB/sec × 10s
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimiterVerdict {
    /// Frame admitted and recorded.
    Ok,
    /// Message count in the window would exceed `max_msgs_per_window`.
    /// Frame is NOT recorded; caller drops + penalizes.
    MessageRateExceeded,
    /// Byte count in the window would exceed `max_bytes_per_window`.
    /// Frame is NOT recorded; caller drops + penalizes.
    ByteRateExceeded,
}

#[derive(Debug, Clone, Copy)]
struct Event {
    at: Instant,
    bytes: u32,
}

/// One aggregate outbound-budget event. Work and bytes are recorded separately.
#[derive(Debug, Clone, Copy)]
struct ServeEvent {
    at: Instant,
    bytes: u64,
    work: u32,
}

/// Per-peer sliding-window counters.
#[derive(Debug, Default)]
struct PeerState {
    events: VecDeque<Event>,
    msgs_in_window: u32,
    bytes_in_window: u64,
}

impl PeerState {
    fn prune(&mut self, now: Instant, window: Duration) {
        let cutoff = now.checked_sub(window);
        if let Some(cutoff) = cutoff {
            while let Some(front) = self.events.front().copied() {
                if front.at >= cutoff {
                    break;
                }
                self.events.pop_front();
                self.msgs_in_window = self.msgs_in_window.saturating_sub(1);
                self.bytes_in_window = self.bytes_in_window.saturating_sub(front.bytes as u64);
            }
        }
    }

    fn record(&mut self, at: Instant, bytes: u32) {
        self.events.push_back(Event { at, bytes });
        self.msgs_in_window = self.msgs_in_window.saturating_add(1);
        self.bytes_in_window = self.bytes_in_window.saturating_add(bytes as u64);
    }
}

/// Node-wide outbound counters. FIFO pruning is amortized O(1); the work cap
/// bounds the number of retained events in a window.
#[derive(Debug, Default)]
struct AggregateServeState {
    events: VecDeque<ServeEvent>,
    bytes_in_window: u64,
    work_in_window: u32,
}

impl AggregateServeState {
    fn prune(&mut self, now: Instant, window: Duration) {
        let Some(cutoff) = now.checked_sub(window) else {
            return;
        };
        while let Some(front) = self.events.front().copied() {
            if front.at >= cutoff {
                break;
            }
            self.events.pop_front();
            self.bytes_in_window = self.bytes_in_window.saturating_sub(front.bytes);
            self.work_in_window = self.work_in_window.saturating_sub(front.work);
        }
    }

    fn record(&mut self, at: Instant, bytes: u64, work: u32) {
        self.bytes_in_window = self.bytes_in_window.saturating_add(bytes);
        self.work_in_window = self.work_in_window.saturating_add(work);
        if self.events.len() >= MAX_AGGREGATE_SERVE_EVENTS {
            if let Some(last) = self.events.back_mut() {
                // Retain the newer timestamp so coalescing never expires usage
                // earlier than the events it replaces.
                last.at = last.at.max(at);
                last.bytes = last.bytes.saturating_add(bytes);
                last.work = last.work.saturating_add(work);
                return;
            }
        }
        self.events.push_back(ServeEvent { at, bytes, work });
    }
}

/// Central limiter. One instance per node; peer_loop consults it on
/// every inbound frame. O(1) amortized per check thanks to FIFO
/// pruning. The same instance also carries the aggregate outbound serve
/// budget when the node answers `RequestModifier` messages.
pub struct ThroughputLimiter {
    limits: ThroughputLimits,
    peers: HashMap<SocketAddr, PeerState>,
    serve: AggregateServeState,
}

impl ThroughputLimiter {
    pub fn new(limits: ThroughputLimits) -> Self {
        Self {
            limits,
            peers: HashMap::new(),
            serve: AggregateServeState::default(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(ThroughputLimits::default())
    }

    pub fn limits(&self) -> ThroughputLimits {
        self.limits
    }

    /// Check whether a frame of `bytes` bytes from `peer` can be
    /// admitted at time `now`. If the verdict is `Ok`, the frame has
    /// been recorded against the window; otherwise state is untouched.
    pub fn check_and_record(
        &mut self,
        peer: SocketAddr,
        now: Instant,
        bytes: u32,
    ) -> LimiterVerdict {
        let state = self.peers.entry(peer).or_default();
        state.prune(now, self.limits.window);

        // Would admitting push us over either cap?
        if state.msgs_in_window >= self.limits.max_msgs_per_window {
            return LimiterVerdict::MessageRateExceeded;
        }
        let next_bytes = state.bytes_in_window.saturating_add(bytes as u64);
        if next_bytes > self.limits.max_bytes_per_window {
            return LimiterVerdict::ByteRateExceeded;
        }

        state.record(now, bytes);
        LimiterVerdict::Ok
    }

    /// Record a frame the caller admitted **despite** a
    /// [`LimiterVerdict::ByteRateExceeded`] verdict, so the sliding window
    /// still reflects its cost.
    ///
    /// The byte cap bounds resource use, but a frame delivering a modifier we
    /// asked for cannot be dropped without hurting ourselves: the delivery
    /// checker never sees the delivery, times out, and charges the honest
    /// holder a `NonDelivery` penalty plus a body-delivery-streak failure for a
    /// drop we caused. Callers that admit such a frame must call this so the
    /// window does not under-count and the peer's next non-exempt frame is
    /// judged against its true rate.
    ///
    /// The message cap is unaffected — it is checked first and still rejects.
    pub fn record_admitted_over_cap(&mut self, peer: SocketAddr, now: Instant, bytes: u32) {
        let state = self.peers.entry(peer).or_default();
        state.prune(now, self.limits.window);
        state.record(now, bytes);
    }

    /// Bytes `peer` may still be charged in the current window before either
    /// the per-peer byte cap or the aggregate outbound byte cap is reached.
    /// Only the byte axis is considered.
    pub fn remaining_bytes(&mut self, peer: SocketAddr, now: Instant) -> u64 {
        let state = self.peers.entry(peer).or_default();
        state.prune(now, self.limits.window);
        self.serve.prune(now, self.limits.window);
        let peer_remaining = self
            .limits
            .max_bytes_per_window
            .saturating_sub(state.bytes_in_window);
        let aggregate_remaining =
            MAX_AGGREGATE_SERVE_BYTES_PER_WINDOW.saturating_sub(self.serve.bytes_in_window);
        peer_remaining.min(aggregate_remaining)
    }

    /// Number of additional requested modifier IDs that may be processed across
    /// all peers in the current outbound window.
    pub fn remaining_serve_work(&mut self, now: Instant) -> u32 {
        self.serve.prune(now, self.limits.window);
        MAX_AGGREGATE_SERVE_WORK_PER_WINDOW.saturating_sub(self.serve.work_in_window)
    }

    /// Charge request-processing work before looking up the requested IDs.
    /// Returns `false` without recording anything when the aggregate work cap
    /// would be exceeded.
    pub fn try_record_serve_work(&mut self, now: Instant, work: u32) -> bool {
        self.serve.prune(now, self.limits.window);
        if work > MAX_AGGREGATE_SERVE_WORK_PER_WINDOW.saturating_sub(self.serve.work_in_window) {
            return false;
        }
        self.serve.record(now, 0, work);
        true
    }

    /// Charge `bytes` to `peer` without a cap check (the caller already
    /// sized the work with [`Self::remaining_bytes`]). The bytes also count
    /// against the node-wide outbound budget; disconnecting the peer does not
    /// refund that aggregate usage.
    pub fn record(&mut self, peer: SocketAddr, now: Instant, bytes: u64) {
        let state = self.peers.entry(peer).or_default();
        state.prune(now, self.limits.window);
        state.record(now, u32::try_from(bytes).unwrap_or(u32::MAX));
        self.serve.prune(now, self.limits.window);
        self.serve.record(now, bytes, 0);
    }

    /// Drop per-peer state on disconnect. Frees the per-peer
    /// bookkeeping; over-limit peers that reconnect start fresh. Note
    /// the limiter does NOT enforce reconnect cooldowns — that's the
    /// job of `peer_manager`'s ban escalation.
    pub fn forget_peer(&mut self, peer: &SocketAddr) {
        self.peers.remove(peer);
    }

    /// Test helper: current message count in the window for a peer.
    #[cfg(test)]
    fn msgs_in_window(&self, peer: &SocketAddr) -> u32 {
        self.peers.get(peer).map(|s| s.msgs_in_window).unwrap_or(0)
    }

    /// Test helper: current byte count in the window for a peer.
    #[cfg(test)]
    fn bytes_in_window(&self, peer: &SocketAddr) -> u64 {
        self.peers.get(peer).map(|s| s.bytes_in_window).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn tight_limits() -> ThroughputLimits {
        // Small caps so tests don't need to enqueue thousands of
        // events.
        ThroughputLimits {
            window: Duration::from_secs(10),
            max_msgs_per_window: 3,
            max_bytes_per_window: 300,
        }
    }

    #[test]
    fn first_check_on_unseen_peer_passes() {
        let mut l = ThroughputLimiter::new(tight_limits());
        let now = Instant::now();
        assert_eq!(l.check_and_record(peer(1), now, 50), LimiterVerdict::Ok);
        assert_eq!(l.msgs_in_window(&peer(1)), 1);
        assert_eq!(l.bytes_in_window(&peer(1)), 50);
    }

    #[test]
    fn at_limit_admits_then_rejects() {
        let mut l = ThroughputLimiter::new(tight_limits());
        let now = Instant::now();
        let p = peer(1);
        // 3 messages: each 50 bytes, total 150 — under both caps.
        assert_eq!(l.check_and_record(p, now, 50), LimiterVerdict::Ok);
        assert_eq!(l.check_and_record(p, now, 50), LimiterVerdict::Ok);
        assert_eq!(l.check_and_record(p, now, 50), LimiterVerdict::Ok);
        // 4th would push msg count over cap=3.
        assert_eq!(
            l.check_and_record(p, now, 50),
            LimiterVerdict::MessageRateExceeded
        );
        // Over-limit frame NOT recorded.
        assert_eq!(l.msgs_in_window(&p), 3);
    }

    #[test]
    fn byte_cap_enforced_independently_of_msg_cap() {
        let limits = ThroughputLimits {
            window: Duration::from_secs(10),
            max_msgs_per_window: 100,
            max_bytes_per_window: 200,
        };
        let mut l = ThroughputLimiter::new(limits);
        let now = Instant::now();
        let p = peer(1);
        assert_eq!(l.check_and_record(p, now, 100), LimiterVerdict::Ok);
        assert_eq!(l.check_and_record(p, now, 100), LimiterVerdict::Ok);
        // 3rd frame of 100 bytes would push bytes_in_window to 300 > 200.
        assert_eq!(
            l.check_and_record(p, now, 100),
            LimiterVerdict::ByteRateExceeded
        );
        assert_eq!(l.bytes_in_window(&p), 200);
    }

    #[test]
    fn cross_peer_isolation() {
        let mut l = ThroughputLimiter::new(tight_limits());
        let now = Instant::now();
        // Exhaust peer 1.
        for _ in 0..3 {
            let _ = l.check_and_record(peer(1), now, 50);
        }
        assert_eq!(
            l.check_and_record(peer(1), now, 50),
            LimiterVerdict::MessageRateExceeded
        );
        // Peer 2 unaffected.
        assert_eq!(l.check_and_record(peer(2), now, 50), LimiterVerdict::Ok);
    }

    #[test]
    fn window_slide_drops_old_events() {
        let mut l = ThroughputLimiter::new(tight_limits());
        let t0 = Instant::now();
        let p = peer(1);
        for _ in 0..3 {
            let _ = l.check_and_record(p, t0, 50);
        }
        assert_eq!(l.msgs_in_window(&p), 3);
        // 11 s later all three events should be outside the 10 s
        // window.
        let later = t0 + Duration::from_secs(11);
        assert_eq!(l.check_and_record(p, later, 50), LimiterVerdict::Ok);
        // Only the freshly-recorded event remains.
        assert_eq!(l.msgs_in_window(&p), 1);
        assert_eq!(l.bytes_in_window(&p), 50);
    }

    #[test]
    fn partial_window_slide_reclaims_some_budget() {
        let mut l = ThroughputLimiter::new(tight_limits());
        let t0 = Instant::now();
        let p = peer(1);
        // 2 events at t0.
        for _ in 0..2 {
            let _ = l.check_and_record(p, t0, 50);
        }
        // 1 event at t0+5s.
        let t_mid = t0 + Duration::from_secs(5);
        let _ = l.check_and_record(p, t_mid, 50);
        // At t0+11s, the two t0 events fall out but the mid-event
        // remains, so budget allows two more messages.
        let now = t0 + Duration::from_secs(11);
        assert_eq!(l.check_and_record(p, now, 50), LimiterVerdict::Ok);
        assert_eq!(l.check_and_record(p, now, 50), LimiterVerdict::Ok);
        assert_eq!(
            l.check_and_record(p, now, 50),
            LimiterVerdict::MessageRateExceeded
        );
    }

    #[test]
    fn forget_peer_clears_state() {
        let mut l = ThroughputLimiter::new(tight_limits());
        let now = Instant::now();
        let p = peer(1);
        for _ in 0..3 {
            let _ = l.check_and_record(p, now, 50);
        }
        l.forget_peer(&p);
        // New budget — full quota available again.
        assert_eq!(l.check_and_record(p, now, 50), LimiterVerdict::Ok);
        assert_eq!(l.msgs_in_window(&p), 1);
    }

    #[test]
    fn aggregate_serve_bytes_are_shared_across_peers() {
        let mut l = ThroughputLimiter::new(SERVE_LIMITS);
        let now = Instant::now();
        let per_peer = SERVE_LIMITS.max_bytes_per_window;

        for port in 1..=4 {
            l.record(peer(port), now, per_peer);
            assert_eq!(l.remaining_bytes(peer(port), now), 0);
        }
        assert_eq!(l.remaining_bytes(peer(5), now), 0);

        l.forget_peer(&peer(1));
        assert_eq!(
            l.remaining_bytes(peer(5), now),
            0,
            "peer cleanup must not refund the aggregate budget"
        );

        let later = now + SERVE_LIMITS.window + Duration::from_secs(1);
        assert_eq!(
            l.remaining_bytes(peer(5), later),
            SERVE_LIMITS.max_bytes_per_window
        );
    }

    #[test]
    fn aggregate_serve_work_is_shared_across_peers_and_messages() {
        let mut l = ThroughputLimiter::new(SERVE_LIMITS);
        let now = Instant::now();
        let batch = 400u32;

        for _ in 0..MAX_AGGREGATE_SERVE_WORK_PER_WINDOW / batch {
            assert!(l.try_record_serve_work(now, batch));
        }
        assert_eq!(l.remaining_serve_work(now), 0);
        assert!(!l.try_record_serve_work(now, 1));
        assert_eq!(l.remaining_serve_work(now), 0);

        let later = now + SERVE_LIMITS.window + Duration::from_secs(1);
        assert_eq!(
            l.remaining_serve_work(later),
            MAX_AGGREGATE_SERVE_WORK_PER_WINDOW
        );
        assert!(l.try_record_serve_work(later, batch));
    }

    #[test]
    fn aggregate_serve_event_queue_is_bounded() {
        let mut state = AggregateServeState::default();
        let now = Instant::now();
        for _ in 0..=MAX_AGGREGATE_SERVE_EVENTS {
            state.record(now, 1, 1);
        }
        assert_eq!(state.events.len(), MAX_AGGREGATE_SERVE_EVENTS);
        assert_eq!(state.bytes_in_window, MAX_AGGREGATE_SERVE_EVENTS as u64 + 1);
        assert_eq!(state.work_in_window, MAX_AGGREGATE_SERVE_EVENTS as u32 + 1);
    }

    #[test]
    fn one_peer_can_spend_its_full_budget_without_exhausting_aggregate() {
        let mut l = ThroughputLimiter::new(SERVE_LIMITS);
        let now = Instant::now();
        l.record(peer(1), now, SERVE_LIMITS.max_bytes_per_window);

        assert_eq!(l.remaining_bytes(peer(1), now), 0);
        assert_eq!(
            l.remaining_bytes(peer(2), now),
            SERVE_LIMITS.max_bytes_per_window
        );
    }

    #[test]
    fn overlimit_frame_does_not_push_further_state() {
        // A rejected check must not mutate counters — repeat calls
        // observe the same state.
        let mut l = ThroughputLimiter::new(tight_limits());
        let now = Instant::now();
        let p = peer(1);
        for _ in 0..3 {
            let _ = l.check_and_record(p, now, 50);
        }
        let before_msgs = l.msgs_in_window(&p);
        let before_bytes = l.bytes_in_window(&p);
        for _ in 0..5 {
            let v = l.check_and_record(p, now, 50);
            assert!(matches!(v, LimiterVerdict::MessageRateExceeded));
        }
        assert_eq!(l.msgs_in_window(&p), before_msgs);
        assert_eq!(l.bytes_in_window(&p), before_bytes);
    }

    #[test]
    fn default_limits_match_spec() {
        let l = ThroughputLimits::default();
        assert_eq!(l.window, Duration::from_secs(10));
        assert_eq!(l.max_msgs_per_window, 10_000); // 1000 × 10
        assert_eq!(l.max_bytes_per_window, 20_000_000); // 2 MB × 10
    }

    // Regression pin for the 2026-07-04 testnet stall: a Scala peer in
    // delivery-recovery re-requests every non-delivered modifier as a
    // single-id RequestModifier (~43 bytes on the wire), rescheduled in
    // synchronized bursts of ~400 frames, on top of 1/s SyncInfo. The
    // old 1,000 msgs/window default dropped exactly those frames on the
    // only body-holding link and the starvation became self-sustaining.
    // The default message cap must keep admitting this honest storm.
    #[test]
    fn scala_recovery_storm_survives_default_limits() {
        let mut l = ThroughputLimiter::with_defaults();
        let p = peer(1);
        let start = Instant::now();
        let mut admitted = 0u32;
        // 10 one-second rounds: one SyncInfo (~100 B) + a 400-frame
        // burst of single-id RequestModifiers (~43 B each).
        for sec in 0..10u64 {
            let now = start + Duration::from_secs(sec);
            assert_eq!(l.check_and_record(p, now, 100), LimiterVerdict::Ok);
            admitted += 1;
            for _ in 0..400 {
                assert_eq!(
                    l.check_and_record(p, now, 43),
                    LimiterVerdict::Ok,
                    "recovery-storm frame dropped at second {sec}"
                );
                admitted += 1;
            }
        }
        // The whole storm fits in one window and exceeds the OLD
        // 1,000-msg cap several times over — encoding that a future
        // re-lowering of the default reintroduces the stall.
        assert!(admitted > 1_000, "storm no longer exercises the old cap");
    }

    #[test]
    fn record_admitted_over_cap_charges_the_window() {
        // An exempted frame must still cost the peer its bytes, or the byte
        // axis silently under-counts a peer that only ever sends deliveries.
        let mut l = ThroughputLimiter::new(tight_limits());
        let now = Instant::now();
        let p = peer(1);
        // tight_limits: 300 bytes per window, so a second 200-byte frame is
        // over the cap.
        assert_eq!(l.check_and_record(p, now, 200), LimiterVerdict::Ok);
        assert_eq!(
            l.check_and_record(p, now, 200),
            LimiterVerdict::ByteRateExceeded
        );
        l.record_admitted_over_cap(p, now, 200);
        assert_eq!(l.bytes_in_window(&p), 400, "over-cap bytes are charged");
        assert_eq!(l.msgs_in_window(&p), 2, "over-cap frames count as messages");
    }

    #[test]
    fn record_admitted_over_cap_bytes_expire_with_the_window() {
        // Exempted bytes are ordinary window events, not a permanent debt.
        let mut l = ThroughputLimiter::new(tight_limits());
        let t0 = Instant::now();
        let p = peer(1);
        l.record_admitted_over_cap(p, t0, 10_000);
        assert_eq!(l.bytes_in_window(&p), 10_000);
        let later = t0 + Duration::from_secs(11);
        assert_eq!(l.check_and_record(p, later, 50), LimiterVerdict::Ok);
        assert_eq!(l.bytes_in_window(&p), 50);
    }

    #[test]
    fn body_catchup_burst_exceeds_the_default_byte_cap() {
        // Why the exemption exists: catching bodies up from ONE holder is the
        // ordinary traffic pattern that saturates 2 MB/s. Twenty 1.5 MB blocks
        // inside the 10 s window is well past the 20 MB budget, so without the
        // exemption the tail of this burst is dropped — and our own delivery
        // checker charges the holder NonDelivery for it.
        let mut l = ThroughputLimiter::with_defaults();
        let p = peer(1);
        let start = Instant::now();
        let mut dropped = 0u32;
        for i in 0..20u64 {
            let now = start + Duration::from_millis(i * 100);
            if l.check_and_record(p, now, 1_500_000) == LimiterVerdict::ByteRateExceeded {
                dropped += 1;
            }
        }
        assert!(
            dropped > 0,
            "a single-holder body catch-up must be able to hit the byte cap, \
             otherwise this regression pin proves nothing"
        );
    }
}
