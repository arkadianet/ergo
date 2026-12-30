//! Transaction-modifier delivery bookkeeping for [`SyncCoordinator`].
//!
//! The coordinator treats transactions as just another modifier type
//! for delivery tracking — it doesn't parse or validate them; the
//! node-side handler filters against the mempool before registering a
//! request here.

use std::collections::BTreeMap;
use std::time::Instant;

use ergo_p2p::delivery::{DeliveryAction, ModifierStatus};
use ergo_p2p::message;
use ergo_p2p::peer::PeerId;
use ergo_p2p::types::{InvData, ModifierTypeId};
use tracing::warn;

use super::tx_sources::{TxDelivery, TxSource};
use super::{Action, SyncCoordinator};

const TX_TYPE: u8 = ModifierTypeId::Transaction as u8;

fn request_action(peer: PeerId, ids: Vec<[u8; 32]>) -> Option<Action> {
    match message::serialize_inv(&InvData {
        type_id: TX_TYPE,
        ids,
    }) {
        Ok(payload) => Some(Action::SendToPeer {
            peer,
            code: message::CODE_REQUEST_MODIFIER,
            payload,
        }),
        Err(e) => {
            warn!(error = %e, "failed to serialize tx RequestModifier");
            None
        }
    }
}

impl SyncCoordinator {
    /// Register a RequestModifier for `tx_ids`, announced by `peer`. Returns
    /// the `(actions, requested_count)` pair: `actions` holds the `SendToPeer`
    /// with the serialized RequestModifier (or is empty if every id was
    /// skipped, the per-peer cap blocks further requests, or serialization
    /// fails), and `requested_count` is the number of ids ACTUALLY registered
    /// and emitted in that RequestModifier.
    /// Callers use the count for observability; it never exceeds the number
    /// of `tx_ids` passed in and reflects the post-dedupe/cap reality, not
    /// the advertised set. The count is `0` exactly when `actions` is empty.
    ///
    /// Skipped are ids already received or held off, ids this peer answered
    /// for within the last minute without the transaction being taken, and
    /// ids in flight to another peer. For the last, `peer` is remembered as
    /// another source unless it was itself asked in the last minute.
    pub fn request_transactions(
        &mut self,
        peer: PeerId,
        tx_ids: &[[u8; 32]],
        now: Instant,
    ) -> (Vec<Action>, usize) {
        let mut wanted = Vec::with_capacity(tx_ids.len());
        for id in tx_ids {
            if self.tx_sources.is_held_off(id, now) {
                continue;
            }
            if self.delivery.status(TX_TYPE, id) == ModifierStatus::Requested {
                if !self.delivery.asked_recently(TX_TYPE, id, &peer) {
                    self.tx_sources.add_waiting(*id, peer);
                }
            } else if !self.delivery.answered_recently(TX_TYPE, id, &peer) {
                wanted.push(*id);
            }
        }
        let registered = self.delivery.request(peer, TX_TYPE, &wanted, now);
        if registered.is_empty() {
            return (Vec::new(), 0);
        }
        let requested_count = registered.len();
        match request_action(peer, registered) {
            Some(action) => (vec![action], requested_count),
            None => (Vec::new(), 0),
        }
    }

    /// Check delivery ownership when a tx arrives. Caller dispatches
    /// on the returned verdict:
    ///   Accept  → hand off to the mempool, then report what became of it
    ///             with [`Self::on_transaction_outcome`]
    ///   Ignore  → duplicate delivery, drop silently
    ///   Reject  → unsolicited modifier, penalize sender
    ///
    /// An accepted tx advances `last_modifier_got_time` exactly like
    /// [`SyncCoordinator::on_modifier_received`] — Scala's
    /// `lastModifierGotTime` covers every accepted modifier type, and a
    /// stalled NonDelivery gate must not fire on a peer that is actively
    /// delivering transactions.
    pub fn on_transaction_received(
        &mut self,
        peer: PeerId,
        tx_id: &[u8; 32],
        now: Instant,
    ) -> DeliveryAction {
        let action = self.delivery.on_received(TX_TYPE, tx_id, &peer);
        self.delivery.note_answer(TX_TYPE, tx_id, &peer, now);
        if let DeliveryAction::Accept = action {
            self.last_modifier_got_time = Some(now);
        }
        action
    }

    /// Record what admission made of a transaction accepted from `peer`. The
    /// id counts as received only when `outcome` settles it; otherwise it can
    /// be requested again, from the next announcer or after the hold-off.
    pub fn on_transaction_outcome(
        &mut self,
        peer: PeerId,
        tx_id: &[u8; 32],
        outcome: TxDelivery,
        now: Instant,
    ) {
        match outcome {
            TxDelivery::Settled => {
                self.delivery.mark_received(TX_TYPE, tx_id);
                self.tx_sources.take_waiting(tx_id);
            }
            TxDelivery::TryAnotherPeer => {
                self.delivery.release_answered(TX_TYPE, tx_id, &peer, now);
                self.tx_sources.queue_refetch(*tx_id);
            }
            TxDelivery::HoldOff => {
                self.delivery.release_answered(TX_TYPE, tx_id, &peer, now);
                self.tx_sources.take_waiting(tx_id);
                self.tx_sources.hold_off(*tx_id, now);
            }
        }
    }

    /// Ask the next announcer for every transaction whose request ended
    /// without a usable copy. `source` decides per candidate; an announcer
    /// whose answer was refused within the last minute is dropped without
    /// asking it. Announcers that have to wait, or have no request slot free,
    /// are tried again from the next tick on. Returns the actions and the
    /// number of ids requested.
    pub fn refetch_transactions(
        &mut self,
        now: Instant,
        source: impl Fn(PeerId, &[u8; 32]) -> TxSource,
    ) -> (Vec<Action>, usize) {
        let mut by_peer: BTreeMap<PeerId, Vec<[u8; 32]>> = BTreeMap::new();
        for id in self.tx_sources.take_refetch() {
            match self.delivery.status(TX_TYPE, &id) {
                ModifierStatus::Requested => continue,
                ModifierStatus::Received => {
                    self.tx_sources.take_waiting(&id);
                    continue;
                }
                ModifierStatus::Unknown | ModifierStatus::Failed => {}
            }
            let mut asked = false;
            let mut kept = false;
            for peer in self.tx_sources.take_waiting(&id) {
                if !asked {
                    if self.delivery.answered_recently(TX_TYPE, &id, &peer) {
                        continue;
                    }
                    match source(peer, &id) {
                        TxSource::Drop => continue,
                        TxSource::Later => {}
                        TxSource::Ask => {
                            asked = !self.delivery.request(peer, TX_TYPE, &[id], now).is_empty();
                            if asked {
                                by_peer.entry(peer).or_default().push(id);
                                continue;
                            }
                        }
                    }
                }
                self.tx_sources.add_waiting(id, peer);
                kept = true;
            }
            if kept && !asked {
                self.tx_sources.defer_refetch(id);
            }
        }
        let requested = by_peer.values().map(Vec::len).sum();
        let actions = by_peer
            .into_iter()
            .flat_map(|(peer, ids)| {
                ids.chunks(message::MAX_INV_OBJECTS)
                    .filter_map(|ids| request_action(peer, ids.to_vec()))
                    .collect::<Vec<_>>()
            })
            .collect();
        (actions, requested)
    }

    /// Whether this copy of a transaction (a hash of its bytes and the id they
    /// came under) already failed admission on this full-block tip. Another peer relaying the same copy brings nothing
    /// new, and is not blamed for it a second time.
    pub fn is_failed_transaction_copy(&self, copy: &[u8; 32], tip: &[u8; 32]) -> bool {
        self.tx_sources.is_failed_copy(copy, tip)
    }

    /// Remember a copy that failed admission on `tip`.
    pub fn note_failed_transaction_copy(&mut self, copy: [u8; 32], tip: [u8; 32]) {
        self.tx_sources.note_failed_copy(copy, tip);
    }

    /// Gauge passthrough for the delivery tracker (see
    /// [`ergo_p2p::delivery::DeliveryGauges`]). Lives on the coordinator so
    /// the node's gauge tick never needs a second mutable borrow path.
    pub fn delivery_gauges(&self) -> ergo_p2p::delivery::DeliveryGauges {
        self.delivery.gauges()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use ergo_p2p::delivery::{DELIVERY_TIMEOUT, MAX_IN_FLIGHT_PER_PEER};

    use super::super::tx_sources::{MAX_OTHER_ANNOUNCERS, TX_HOLD_OFF};
    use super::*;

    fn peer(n: u8) -> PeerId {
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, n), 9030))
    }

    fn id(n: u16) -> [u8; 32] {
        let mut out = [7; 32];
        out[..2].copy_from_slice(&n.to_be_bytes());
        out
    }

    /// The `(peer, ids)` of every RequestModifier in `actions`.
    fn requests(actions: &[Action]) -> Vec<(PeerId, Vec<[u8; 32]>)> {
        actions
            .iter()
            .map(|action| match action {
                Action::SendToPeer {
                    peer,
                    code: message::CODE_REQUEST_MODIFIER,
                    payload,
                } => (*peer, message::deserialize_inv(payload).unwrap().ids),
                other => panic!("expected a RequestModifier, got {other:?}"),
            })
            .collect()
    }

    fn announce(coord: &mut SyncCoordinator, n: u8, tx: [u8; 32], now: Instant) -> usize {
        coord.request_transactions(peer(n), &[tx], now).1
    }

    /// Let every request time out and ask the next announcers. Nobody may be
    /// penalized for a transaction.
    fn time_out(coord: &mut SyncCoordinator, now: &mut Instant) -> Vec<(PeerId, Vec<[u8; 32]>)> {
        *now += DELIVERY_TIMEOUT + Duration::from_millis(1);
        assert!(coord.check_timeouts(*now, &[]).is_empty());
        let (actions, count) = coord.refetch_transactions(*now, |_, _| TxSource::Ask);
        let sent = requests(&actions);
        assert_eq!(count, sent.iter().map(|(_, ids)| ids.len()).sum::<usize>());
        sent
    }

    fn deliver(
        coord: &mut SyncCoordinator,
        n: u8,
        tx: [u8; 32],
        outcome: TxDelivery,
        now: Instant,
    ) -> Vec<(PeerId, Vec<[u8; 32]>)> {
        assert_eq!(
            coord.on_transaction_received(peer(n), &tx, now),
            DeliveryAction::Accept
        );
        coord.on_transaction_outcome(peer(n), &tx, outcome, now);
        requests(&coord.refetch_transactions(now, |_, _| TxSource::Ask).0)
    }

    #[test]
    fn timed_out_transaction_is_asked_of_the_next_announcer_in_order() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        assert_eq!(announce(&mut coord, 1, tx, now), 1);
        assert_eq!(announce(&mut coord, 2, tx, now), 0);
        assert_eq!(announce(&mut coord, 3, tx, now), 0);
        assert_eq!(announce(&mut coord, 2, tx, now), 0);

        assert_eq!(time_out(&mut coord, &mut now), [(peer(2), vec![tx])]);
        assert_eq!(time_out(&mut coord, &mut now), [(peer(3), vec![tx])]);
        assert!(time_out(&mut coord, &mut now).is_empty());
        assert!(time_out(&mut coord, &mut now).is_empty());
        assert_eq!(
            coord.delivery().status(TX_TYPE, &tx),
            ModifierStatus::Unknown
        );
        assert!(coord.tx_sources.is_idle());
        assert_eq!(
            announce(&mut coord, 4, tx, now),
            1,
            "a new announcer is asked"
        );
    }

    #[test]
    fn a_slow_peers_late_copy_is_still_taken_and_the_second_copy_ignored() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        announce(&mut coord, 1, tx, now);
        announce(&mut coord, 2, tx, now);
        time_out(&mut coord, &mut now);

        assert!(deliver(&mut coord, 1, tx, TxDelivery::Settled, now).is_empty());
        assert_eq!(
            coord.on_transaction_received(peer(2), &tx, now),
            DeliveryAction::Ignore,
            "peer 2 answered our request; it is a duplicate, not spam"
        );
        assert_eq!(coord.delivery().total_inflight(), 0);
        assert!(coord.tx_sources.is_idle());
    }

    #[test]
    fn a_failed_copy_moves_on_to_the_next_announcer() {
        let mut coord = SyncCoordinator::new(0);
        let now = Instant::now();
        let tx = id(1);
        announce(&mut coord, 1, tx, now);
        announce(&mut coord, 2, tx, now);

        let next = deliver(&mut coord, 1, tx, TxDelivery::TryAnotherPeer, now);
        assert_eq!(next, [(peer(2), vec![tx])]);
        assert!(deliver(&mut coord, 2, tx, TxDelivery::Settled, now).is_empty());
        assert_eq!(
            coord.delivery().status(TX_TYPE, &tx),
            ModifierStatus::Received
        );
        assert_eq!(announce(&mut coord, 3, tx, now), 0);
        assert!(coord.tx_sources.is_idle());
    }

    #[test]
    fn a_late_failed_copy_leaves_the_request_to_the_current_owner() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        for n in 1..=3 {
            announce(&mut coord, n, tx, now);
        }
        time_out(&mut coord, &mut now);

        let next = deliver(&mut coord, 1, tx, TxDelivery::TryAnotherPeer, now);
        assert!(next.is_empty(), "peer 2 is still being asked");
        // Peer 1 was asked twice in effect; its repeat is not spam.
        assert_eq!(
            coord.on_transaction_received(peer(1), &tx, now),
            DeliveryAction::Ignore
        );
        let next = deliver(&mut coord, 2, tx, TxDelivery::TryAnotherPeer, now);
        assert_eq!(next, [(peer(3), vec![tx])]);
    }

    #[test]
    fn a_peer_whose_copy_failed_is_not_asked_again_at_once() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        announce(&mut coord, 1, tx, now);
        assert!(deliver(&mut coord, 1, tx, TxDelivery::TryAnotherPeer, now).is_empty());

        for _ in 0..5 {
            assert_eq!(announce(&mut coord, 1, tx, now), 0);
        }
        // While another peer is asked it does not queue behind it either.
        assert_eq!(announce(&mut coord, 2, tx, now), 1);
        assert_eq!(announce(&mut coord, 1, tx, now), 0);
        assert!(time_out(&mut coord, &mut now).is_empty());

        now += Duration::from_secs(60);
        coord.check_timeouts(now, &[]);
        assert_eq!(announce(&mut coord, 1, tx, now), 1);
    }

    #[test]
    fn a_transaction_that_cannot_be_taken_yet_is_fetched_again_after_the_hold_off() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        announce(&mut coord, 1, tx, now);
        announce(&mut coord, 2, tx, now);

        let next = deliver(&mut coord, 1, tx, TxDelivery::HoldOff, now);
        assert!(next.is_empty(), "no copy can be taken now");
        for n in 1..=5 {
            assert_eq!(announce(&mut coord, n, tx, now), 0);
        }
        now += TX_HOLD_OFF;
        coord.check_timeouts(now, &[]);
        assert_eq!(announce(&mut coord, 3, tx, now), 1);
    }

    #[test]
    fn disconnect_moves_the_request_on_and_drops_the_peer_as_a_source() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        for n in 1..=3 {
            announce(&mut coord, n, tx, now);
        }
        coord.on_peer_disconnected(&peer(2), now, &[]);
        assert!(coord
            .on_peer_disconnected(&peer(1), now, &[peer(9)])
            .is_empty());
        let (actions, _) = coord.refetch_transactions(now, |_, _| TxSource::Ask);
        assert_eq!(requests(&actions), [(peer(3), vec![tx])]);

        // Reconnected, peer 1 announces again and is a source like any other.
        assert_eq!(announce(&mut coord, 1, tx, now), 0);
        assert_eq!(time_out(&mut coord, &mut now), [(peer(1), vec![tx])]);
        assert!(deliver(&mut coord, 1, tx, TxDelivery::Settled, now).is_empty());
    }

    #[test]
    fn an_announcer_that_is_not_wanted_or_has_no_room_is_passed_over() {
        let mut coord = SyncCoordinator::new(0);
        let now = Instant::now();
        let tx = id(1);
        for n in 1..=4 {
            announce(&mut coord, n, tx, now);
        }
        let full: Vec<_> = (0..MAX_IN_FLIGHT_PER_PEER as u16)
            .map(|n| id(100 + n))
            .collect();
        assert_eq!(
            coord.delivery_mut().request(peer(3), 101, &full, now).len(),
            MAX_IN_FLIGHT_PER_PEER
        );
        coord.on_peer_disconnected(&peer(1), now, &[]);
        let (actions, count) = coord.refetch_transactions(now, |p, _| {
            if p == peer(2) {
                TxSource::Drop
            } else {
                TxSource::Ask
            }
        });
        assert_eq!(count, 1);
        assert_eq!(requests(&actions), [(peer(4), vec![tx])]);
        // Peer 3 may have room later; peer 2 is forgotten.
        assert_eq!(coord.tx_sources.waiting_for(&tx), [peer(3)]);
    }

    #[test]
    fn a_full_window_moves_on_in_messages_of_the_allowed_size() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let ids: Vec<_> = (0..MAX_IN_FLIGHT_PER_PEER as u16).map(id).collect();
        for batch in ids.chunks(message::MAX_INV_OBJECTS) {
            coord.request_transactions(peer(1), batch, now);
            coord.request_transactions(peer(2), batch, now);
        }
        let sent = time_out(&mut coord, &mut now);
        assert_eq!(
            sent.len(),
            MAX_IN_FLIGHT_PER_PEER / message::MAX_INV_OBJECTS
        );
        assert!(sent.iter().all(|(p, _)| *p == peer(2)));
        assert_eq!(coord.delivery().inflight_count(&peer(2)), ids.len());
    }

    #[test]
    fn other_announcers_are_bounded_per_transaction() {
        let mut coord = SyncCoordinator::new(0);
        let now = Instant::now();
        let tx = id(1);
        for n in 1..=40 {
            announce(&mut coord, n, tx, now);
        }
        let waiting = coord.tx_sources.waiting_for(&tx);
        assert_eq!(waiting.len(), MAX_OTHER_ANNOUNCERS);
        assert_eq!(waiting[0], peer(2));
    }

    #[test]
    fn requests_never_outnumber_announcements() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        let mut requested = 0;
        for n in 1..=6 {
            requested += announce(&mut coord, n, tx, now);
        }
        // Nobody ever supplies it.
        for _ in 0..50 {
            requested += time_out(&mut coord, &mut now).len();
        }
        assert_eq!(requested, 6);
    }

    #[test]
    fn an_announcer_that_has_to_wait_is_asked_at_a_later_tick() {
        let mut coord = SyncCoordinator::new(0);
        let mut now = Instant::now();
        let tx = id(1);
        for n in 1..=3 {
            announce(&mut coord, n, tx, now);
        }
        // Peer 2 has to wait, so peer 3 is asked and peer 2 is kept.
        now += DELIVERY_TIMEOUT + Duration::from_millis(1);
        coord.check_timeouts(now, &[]);
        let wait_for_2 = |p: PeerId, _: &[u8; 32]| {
            if p == peer(2) {
                TxSource::Later
            } else {
                TxSource::Ask
            }
        };
        let (actions, _) = coord.refetch_transactions(now, wait_for_2);
        assert_eq!(requests(&actions), vec![(peer(3), vec![tx])]);

        // Only peer 2 is left; it is tried once per tick until it may be asked.
        now += DELIVERY_TIMEOUT + Duration::from_millis(1);
        coord.check_timeouts(now, &[]);
        assert_eq!(coord.refetch_transactions(now, wait_for_2).1, 0);
        assert_eq!(coord.refetch_transactions(now, |_, _| TxSource::Ask).1, 0);
        coord.check_timeouts(now, &[]);
        let (actions, _) = coord.refetch_transactions(now, |_, _| TxSource::Ask);
        assert_eq!(requests(&actions), vec![(peer(2), vec![tx])]);
        assert!(time_out(&mut coord, &mut now).is_empty());
        assert!(coord.tx_sources.is_idle());
    }

    #[test]
    fn a_peer_whose_copy_was_refused_is_passed_over_for_the_next() {
        let mut coord = SyncCoordinator::new(0);
        let now = Instant::now();
        let tx = id(1);
        for n in 1..=3 {
            announce(&mut coord, n, tx, now);
        }
        // Peer 2 becomes the owner through a second announcement while it is
        // also remembered as another source.
        coord.on_peer_disconnected(&peer(1), now, &[]);
        assert_eq!(announce(&mut coord, 2, tx, now), 1);
        assert_eq!(
            deliver(&mut coord, 2, tx, TxDelivery::TryAnotherPeer, now),
            vec![(peer(3), vec![tx])]
        );
    }

    #[test]
    fn failed_copies_are_remembered_for_one_tip() {
        let mut coord = SyncCoordinator::new(0);
        let (tip, other) = ([10; 32], [11; 32]);
        coord.note_failed_transaction_copy([1; 32], tip);
        assert!(coord.is_failed_transaction_copy(&[1; 32], &tip));
        assert!(!coord.is_failed_transaction_copy(&[2; 32], &tip));
        assert!(!coord.is_failed_transaction_copy(&[1; 32], &other));
        coord.note_failed_transaction_copy([2; 32], other);
        assert!(!coord.is_failed_transaction_copy(&[1; 32], &other));
    }
}
