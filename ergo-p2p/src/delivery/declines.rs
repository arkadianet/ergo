//! Socket-local (2,1) requests. Positive deliveries still use the ordinary
//! typed ID and sender checks. Only declines need an assignment generation.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use super::{
    Asked, DeliveryTracker, InflightRequest, ModifierKey, DELIVERY_TIMEOUT, MAX_IN_FLIGHT_PER_PEER,
};
use crate::extensions::{ExtensionError, ExtensionMessage};
use crate::message::MAX_INV_OBJECTS;
use crate::peer::PeerId;
use crate::types::ModifierTypeId;

const MAX_TAGS_PER_PEER: usize = 64;
/// Reserve one possible cooldown entry per retained position. A burst of
/// declines cannot exhaust the budget and force an immediate retry loop.
const MAX_POSITIONS: usize = 32 * MAX_IN_FLIGHT_PER_PEER;

struct Position {
    id: [u8; 32],
    generation: u64,
    request: u64,
}

impl Position {
    // A secondary request can outlive the primary, for example after a
    // faster valid delivery or a decline. Its own wait must still be
    // released, but only if this is the same request to that sender.
    fn live(
        &self,
        kind: u8,
        peer: &PeerId,
        inflight: &HashMap<ModifierKey, InflightRequest>,
        asked: &Asked,
    ) -> bool {
        let key = (kind, self.id);
        if asked.latest_request(peer, &key) != Some(self.request) {
            return false;
        }
        match inflight.get(&key) {
            Some(r) if r.peer == *peer => r.generation == self.generation,
            _ => asked.waits_for(peer, &key),
        }
    }
}

struct TaggedRequest {
    kind: u8,
    positions: Vec<Position>,
}

impl TaggedRequest {
    fn live(
        &self,
        peer: &PeerId,
        inflight: &HashMap<ModifierKey, InflightRequest>,
        asked: &Asked,
    ) -> bool {
        self.positions
            .iter()
            .any(|pos| pos.live(self.kind, peer, inflight, asked))
    }
}

#[derive(Default)]
struct PeerTags {
    last: u32,
    requests: HashMap<u32, TaggedRequest>,
    positions: usize,
    /// Only the three allowed section types can appear here.
    declined_at: HashMap<u8, Instant>,
}

impl PeerTags {
    fn prune(
        &mut self,
        peer: &PeerId,
        inflight: &HashMap<ModifierKey, InflightRequest>,
        asked: &Asked,
    ) -> usize {
        let before = self.positions;
        self.requests.retain(|_, request| {
            if request.live(peer, inflight, asked) {
                true
            } else {
                self.positions -= request.positions.len();
                false
            }
        });
        before - self.positions
    }
}

#[derive(Default)]
pub(super) struct Declines {
    peers: HashMap<PeerId, PeerTags>,
    positions: usize,
    pub(super) cooldown: HashMap<ModifierKey, Instant>,
}

impl Declines {
    /// A pending hedge promoted to primary without another send keeps
    /// the original generation. Only the exceptional reattachment path
    /// needs to search the bounded set of at most 64 live tags.
    pub(super) fn pending_generation(
        &self,
        peer: &PeerId,
        key: &ModifierKey,
        asked: &Asked,
    ) -> Option<u64> {
        let tags = self.peers.get(peer)?;
        let number = asked.latest_request(peer, key)?;
        tags.requests
            .values()
            .filter(|request| request.kind == key.0)
            .flat_map(|request| &request.positions)
            .find(|position| position.id == key.1 && position.request == number)
            .map(|position| position.generation)
    }

    pub(super) fn cooling(&self, key: &ModifierKey, now: Instant) -> bool {
        self.cooldown
            .get(key)
            .is_some_and(|at| now.saturating_duration_since(*at) < DELIVERY_TIMEOUT)
    }

    pub(super) fn sweep(
        &mut self,
        inflight: &HashMap<ModifierKey, InflightRequest>,
        asked: &Asked,
        now: Instant,
    ) {
        self.cooldown
            .retain(|_, at| now.saturating_duration_since(*at) < DELIVERY_TIMEOUT);
        for (peer, tags) in &mut self.peers {
            self.positions -= tags.prune(peer, inflight, asked);
        }
    }
}

impl DeliveryTracker {
    /// Call at dispatch, after normal delivery registration. On exhaustion
    /// send 22 instead. Never recycle a tag for the lifetime of this socket.
    pub fn tag_section_request(&mut self, peer: PeerId, kind: u8, ids: &[[u8; 32]]) -> Option<u32> {
        if !ModifierTypeId::is_block_body_section(kind)
            || !(1..=MAX_INV_OBJECTS).contains(&ids.len())
        {
            return None;
        }
        let mut positions = Vec::with_capacity(ids.len());
        let mut seen = HashSet::with_capacity(ids.len());
        for &id in ids {
            let key = (kind, id);
            if !seen.insert(id) {
                return None;
            }
            positions.push(Position {
                id,
                generation: self.inflight.get(&key)?.generation,
                request: self.asked.latest_request(&peer, &key)?,
            });
        }
        let tags = self.declines.peers.entry(peer).or_default();
        if tags.requests.len() >= MAX_TAGS_PER_PEER
            || tags.positions + ids.len() > MAX_IN_FLIGHT_PER_PEER
        {
            self.declines.positions -= tags.prune(&peer, &self.inflight, &self.asked);
        }
        if tags.requests.len() >= MAX_TAGS_PER_PEER
            || tags.positions + ids.len() > MAX_IN_FLIGHT_PER_PEER
            || self.declines.positions + self.declines.cooldown.len() + ids.len() > MAX_POSITIONS
        {
            return None;
        }
        let tag = tags.last.checked_add(1)?;
        tags.last = tag;
        tags.positions += ids.len();
        self.declines.positions += ids.len();
        tags.requests.insert(tag, TaggedRequest { kind, positions });
        Some(tag)
    }

    pub fn forget_section_tags(&mut self, peer: &PeerId) {
        if let Some(tags) = self.declines.peers.remove(peer) {
            self.declines.positions -= tags.positions;
        }
    }

    pub fn has_section_tag(&self, peer: PeerId, tag: u32) -> bool {
        self.declines
            .peers
            .get(&peer)
            .and_then(|t| t.requests.get(&tag))
            .is_some_and(|request| request.live(&peer, &self.inflight, &self.asked))
    }

    /// A brief preference for other suppliers of this type. No penalty or
    /// exclusion if this is the last peer, or the only one with coverage.
    pub fn recently_declined(&self, peer: &PeerId, kind: u8, now: Instant) -> bool {
        self.declines
            .peers
            .get(peer)
            .and_then(|t| t.declined_at.get(&kind))
            .is_some_and(|at| now.saturating_duration_since(*at) < DELIVERY_TIMEOUT)
    }

    /// Do not let deferred IDs consume a bucket's room for other heights.
    pub fn decline_backoff(&self, kind: u8, id: &[u8; 32], now: Instant) -> bool {
        self.declines.cooling(&(kind, *id), now)
    }

    /// Validate the *whole* subset before changing any assignment. Reuse the
    /// ordinary bounded HOL reassignment machinery, at most once per typed ID
    /// per delivery interval. A second decline or lack of room leaves the ID
    /// for a later refill, without a timer or a non-delivery charge.
    pub fn on_section_decline(
        &mut self,
        peer: PeerId,
        tag: u32,
        reasons: &[u8],
        now: Instant,
        mut alternate: impl FnMut(&Self, ModifierKey) -> Option<PeerId>,
    ) -> Result<Vec<(PeerId, ModifierKey)>, ExtensionError> {
        let Some(tags) = self.declines.peers.get_mut(&peer) else {
            return Ok(Vec::new());
        };
        let Some(request) = tags.requests.remove(&tag) else {
            return Ok(Vec::new());
        };
        tags.positions -= request.positions.len();
        self.declines.positions -= request.positions.len();
        if !request.live(&peer, &self.inflight, &self.asked) {
            return Ok(Vec::new());
        }
        let reasons = ExtensionMessage::unpack_decline(reasons, request.positions.len())?;
        let mut moved = Vec::new();
        let kind = request.kind;
        for (position, reason) in request.positions.into_iter().zip(reasons) {
            if reason.is_none() || !position.live(kind, &peer, &self.inflight, &self.asked) {
                continue;
            }
            let id = position.id;
            let key = (kind, id);
            self.asked.declined(&peer, &key);
            if let Some(tags) = self.declines.peers.get_mut(&peer) {
                tags.declined_at.insert(kind, now);
            }
            if !self
                .inflight
                .get(&key)
                .is_some_and(|r| r.peer == peer && r.generation == position.generation)
            {
                // A hedge can release its own window slot, never the primary.
                continue;
            }
            if !self.declines.cooling(&key, now) {
                if let Some(new) = alternate(self, key) {
                    if self.reassign(kind, &id, new, now) {
                        moved.push((new, key));
                    }
                }
            }
            if self.inflight.get(&key).is_some_and(|r| r.peer == peer) {
                self.release_owner(&key, &peer);
                self.late_acceptable.grant(key, peer, now);
            }
            self.declines.cooldown.insert(key, now);
        }
        Ok(moved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery::{DeliveryAction, ModifierStatus};
    use std::time::Duration;

    fn peer(port: u16) -> PeerId {
        PeerId::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn decline_is_one_shot_and_only_moves_still_owned_positions() {
        let mut tracker = DeliveryTracker::new();
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let ids = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let now = Instant::now();
        tracker.request(a, 104, &ids, now);
        let tag = tracker.tag_section_request(a, 104, &ids).unwrap();
        // A partial reply won the first position, an ordinary hedge moved
        // the third, and the fourth remains with A.
        tracker.note_answer(104, &ids[0], &a, now);
        tracker.mark_received(104, &ids[0]);
        assert!(tracker.reassign(104, &ids[2], b, now));
        let before = tracker.section_room(&a, 104);
        assert!(tracker
            .on_section_decline(c, tag, &[0x39], now, |_, _| panic!())
            .unwrap()
            .is_empty());
        assert!(tracker.has_section_tag(a, tag));
        let later = now + Duration::from_millis(100);
        let moved = tracker
            .on_section_decline(a, tag, &[0x39], later, |_, _| Some(c))
            .unwrap();
        assert_eq!(moved, vec![(c, (104, ids[1]))]);
        assert_eq!(tracker.section_room(&a, 104), before + 2);
        assert_eq!(tracker.asked.progress(&a), Some(now));
        assert!(!tracker.owes(104, &ids[1], &a));
        assert_eq!(
            tracker.on_received(104, &ids[1], &a),
            DeliveryAction::Accept
        );
        assert_eq!(tracker.inflight_count(&b), 1);
        assert_eq!(tracker.inflight_count(&a), 1);
        assert_eq!(tracker.inflight_count(&c), 1);
        assert!(!tracker.has_section_tag(a, tag));
        assert!(tracker
            .on_section_decline(a, tag, &[0x40], later, |_, _| panic!())
            .unwrap()
            .is_empty());
        assert_eq!(tracker.inflight_count(&a), 1);
    }

    #[test]
    fn stale_declines_cannot_release_a_new_assignment_at_the_same_instant() {
        let mut tracker = DeliveryTracker::new();
        let a = peer(1);
        let ids = [[1; 32], [2; 32]];
        let now = Instant::now();
        tracker.request(a, 102, &ids, now);
        let first = tracker.tag_section_request(a, 102, &ids).unwrap();
        tracker.test_reset_status(102, &ids[0]);
        tracker.request(a, 102, &ids[..1], now);
        let second = tracker.tag_section_request(a, 102, &ids[..1]).unwrap();
        assert!(second > first);
        // The other ID keeps the first tag live.
        assert!(tracker
            .on_section_decline(a, first, &[1], now, |_, _| panic!())
            .unwrap()
            .is_empty());
        assert_eq!(tracker.inflight_count(&a), 2);
        assert!(tracker.has_section_tag(a, second));
        tracker.cancel_peer(&a, now);
        assert!(!tracker.has_section_tag(a, second));
        assert_eq!(tracker.declines.positions, 0);
    }

    #[test]
    fn hedge_decline_releases_only_its_own_wait_and_no_window_credit() {
        let mut tracker = DeliveryTracker::new();
        let (primary, hedge) = (peer(1), peer(2));
        let id = [1; 32];
        let now = Instant::now();
        let room = tracker.section_room(&hedge, 102);
        tracker.request(primary, 102, &[id], now);
        tracker.register_hedge_peers(102, &[id], &[hedge], now);
        let tag = tracker.tag_section_request(hedge, 102, &[id]).unwrap();
        assert_eq!(tracker.section_room(&hedge, 102), room - 1);
        tracker
            .on_section_decline(hedge, tag, &[3], now, |_, _| panic!())
            .unwrap();
        assert_eq!(tracker.section_room(&hedge, 102), room);
        assert_eq!(tracker.inflight_count(&primary), 1);
        assert_eq!(tracker.asked.progress(&hedge), None);
        assert_eq!(
            tracker.on_received(102, &id, &hedge),
            DeliveryAction::Accept
        );
    }

    #[test]
    fn second_decline_backs_off_without_penalty_or_stale_timer() {
        let mut tracker = DeliveryTracker::new();
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let id = [9; 32];
        let now = Instant::now();
        tracker.request(a, 108, &[id], now);
        let first = tracker.tag_section_request(a, 108, &[id]).unwrap();
        let moved = tracker
            .on_section_decline(a, first, &[2], now, |_, _| Some(b))
            .unwrap();
        assert_eq!(moved, vec![(b, (108, id))]);
        assert!(!tracker.reassign(108, &id, c, now));
        let second = tracker.tag_section_request(b, 108, &[id]).unwrap();
        tracker
            .on_section_decline(b, second, &[1], now, |_, _| panic!())
            .unwrap();
        assert_eq!(tracker.status(108, &id), ModifierStatus::Unknown);
        assert!(tracker.request(c, 108, &[id], now).is_empty());
        assert!(tracker.request_allow_failed(a, 108, &[id], now).is_empty());
        assert!(tracker.recently_declined(&a, 108, now));
        assert!(!tracker.recently_declined(&a, 102, now));
        let later = now + DELIVERY_TIMEOUT + Duration::from_millis(1);
        let timeout = tracker.check_timeouts(later);
        assert!(timeout.penalize.is_empty());
        assert!(timeout.retryable.is_empty());
        assert!(tracker.declines.cooldown.is_empty());
        assert_eq!(tracker.request(c, 108, &[id], later), vec![id]);
    }

    #[test]
    fn a_hedge_can_decline_after_the_primary_finishes_without_leaving_a_phantom_wait() {
        for positive in [false, true] {
            let mut tracker = DeliveryTracker::new();
            let (a, b) = (peer(1), peer(2));
            let id = [9; 32];
            let now = Instant::now();
            tracker.request(a, 104, &[id], now);
            tracker.register_hedge_peers(104, &[id], &[b], now);
            let first = tracker.tag_section_request(a, 104, &[id]).unwrap();
            let hedge = tracker.tag_section_request(b, 104, &[id]).unwrap();
            if positive {
                tracker.note_answer(104, &id, &a, now);
                tracker.mark_received(104, &id);
            } else {
                let moved = tracker
                    .on_section_decline(a, first, &[2], now, |_, _| Some(b))
                    .unwrap();
                assert!(moved.is_empty(), "never duplicate a waiting hedge");
            }
            assert!(tracker.has_section_tag(b, hedge));
            tracker
                .on_section_decline(b, hedge, &[3], now, |_, _| panic!())
                .unwrap();
            assert!(tracker.may_ask(104, &id, &b));
            if positive {
                assert_eq!(tracker.status(104, &id), ModifierStatus::Received);
            } else {
                let later = now + DELIVERY_TIMEOUT;
                assert_eq!(tracker.request(b, 104, &[id], later), vec![id]);
            }
        }
    }

    #[test]
    fn promotion_without_a_new_wire_request_preserves_a_hedges_decline() {
        let mut tracker = DeliveryTracker::new();
        let (a, b) = (peer(1), peer(2));
        let id = [9; 32];
        let now = Instant::now();
        tracker.request(a, 104, &[id], now);
        tracker.register_hedge_peers(104, &[id], &[b], now);
        let hedge = tracker.tag_section_request(b, 104, &[id]).unwrap();
        tracker.cancel_peer(&a, now);
        assert!(tracker.request(b, 104, &[id], now).is_empty());
        assert_eq!(tracker.inflight_count(&b), 1);
        assert!(tracker.has_section_tag(b, hedge));
        tracker
            .on_section_decline(b, hedge, &[2], now, |_, _| None)
            .unwrap();
        assert_eq!(tracker.inflight_count(&b), 0);
        assert!(tracker.may_ask(104, &id, &b));
    }

    #[test]
    fn live_padding_error_does_not_move_any_position() {
        let mut tracker = DeliveryTracker::new();
        let a = peer(1);
        let ids = [[1; 32], [2; 32]];
        let now = Instant::now();
        tracker.request(a, 102, &ids, now);
        assert_eq!(tracker.tag_section_request(a, 102, &[ids[0], ids[0]]), None);
        let tag = tracker.tag_section_request(a, 102, &ids).unwrap();
        assert!(tracker
            .on_section_decline(a, tag, &[0x81], now, |_, _| panic!())
            .is_err());
        assert_eq!(tracker.inflight_count(&a), 2);
        assert!(tracker.owes(102, &ids[0], &a));
    }

    #[test]
    fn bounded_retention_and_no_tag_wrap() {
        let mut tracker = DeliveryTracker::new();
        let a = peer(1);
        let now = Instant::now();
        // Grow the real section window above the tag cap.
        for n in 0..64 {
            let id = [n; 32];
            tracker.request(a, 102, &[id], now);
            tracker.note_answer(102, &id, &a, now);
            tracker.mark_received(102, &id);
        }
        let ids: Vec<_> = (0..=MAX_TAGS_PER_PEER)
            .map(|n| [100 + n as u8; 32])
            .collect();
        assert!(tracker.tag_section_request(a, 102, &ids[..1]).is_none());
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(tracker.request(a, 102, &[*id], now), vec![*id]);
            let tag = tracker.tag_section_request(a, 102, &[*id]);
            assert_eq!(tag, (i < MAX_TAGS_PER_PEER).then_some(i as u32 + 1));
        }
        for id in &ids {
            tracker.note_answer(102, id, &a, now);
            tracker.mark_received(102, id);
        }
        assert!(!tracker.has_section_tag(a, 1));
        tracker.check_timeouts(now);
        assert_eq!(tracker.declines.positions, 0);
        tracker.request(a, 102, &[[200; 32]], now);
        tracker.declines.peers.get_mut(&a).unwrap().last = u32::MAX;
        assert!(tracker.tag_section_request(a, 102, &[[200; 32]]).is_none());
    }
}
