//! Unanswered requests and the window of block sections per peer.

use super::asked::{
    ANSWER_TTL, MAX_ASKED_PER_PEER, MAX_BYTES_ASKED, MAX_WINDOW, MIN_WINDOW, START_WINDOW,
};
use super::*;

const TX: u8 = 102;
const EXT: u8 = 108;
const HEADER: u8 = 101;

fn peer(n: u16) -> PeerId {
    std::net::SocketAddr::from(([10, 0, 0, 1], n))
}

fn id(n: usize) -> [u8; 32] {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&(n as u64).to_be_bytes());
    id
}

fn ids(range: std::ops::Range<usize>) -> Vec<[u8; 32]> {
    range.map(id).collect()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `peer` delivers a section and it is taken.
fn deliver(tracker: &mut DeliveryTracker, peer: PeerId, n: usize, now: Instant) {
    assert_eq!(
        tracker.on_received(TX, &id(n), &peer),
        DeliveryAction::Accept,
        "{n}"
    );
    tracker.note_answer(TX, &id(n), &peer, now);
    tracker.mark_received(TX, &id(n));
}

// ----- which answers were asked for -----

#[test]
fn an_answer_is_owed_until_it_comes_even_if_another_peer_was_faster() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &[id(1)], now);
    assert!(tracker.reassign(TX, &id(1), peer(2), now + secs(2)));
    deliver(&mut tracker, peer(2), 1, now + secs(3));

    assert!(tracker.owes(TX, &id(1), &peer(1)));
    assert!(!tracker.owes(TX, &id(1), &peer(2)), "it has answered");
    assert_eq!(
        tracker.on_received(TX, &id(1), &peer(1)),
        DeliveryAction::Ignore
    );
    tracker.note_answer(TX, &id(1), &peer(1), now + secs(4));
    assert!(!tracker.owes(TX, &id(1), &peer(1)), "once per request");
}

#[test]
fn a_section_that_comes_after_minutes_is_still_taken() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &[id(1)], now);
    let late = now + secs(200);
    tracker.check_timeouts(now + secs(4));
    tracker.check_timeouts(late);
    assert_eq!(
        tracker.on_received(TX, &id(1), &peer(1)),
        DeliveryAction::Accept
    );
    // Another peer was not asked for it.
    assert_eq!(
        tracker.on_received(TX, &id(1), &peer(2)),
        DeliveryAction::RejectSpam
    );
    tracker.check_timeouts(now + ANSWER_TTL);
    assert_eq!(
        tracker.on_received(TX, &id(1), &peer(1)),
        DeliveryAction::RejectSpam,
        "not for ever"
    );
}

#[test]
fn a_peer_asked_twice_may_answer_twice() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), HEADER, &[id(1)], now);
    tracker.check_timeouts(now + secs(4));
    tracker.request(peer(1), HEADER, &[id(1)], now + secs(4));
    for _ in 0..2 {
        assert!(tracker.owes(HEADER, &id(1), &peer(1)));
        tracker.note_answer(HEADER, &id(1), &peer(1), now + secs(5));
    }
    assert!(!tracker.owes(HEADER, &id(1), &peer(1)));
}

#[test]
fn unanswered_requests_are_bounded_and_forgotten_with_the_peer() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    for round in 0..=(MAX_ASKED_PER_PEER / 400) {
        let batch = ids(round * 400..(round + 1) * 400);
        tracker.register_hedge_peers(HEADER, &batch, &[peer(1)], now);
    }
    assert_eq!(tracker.gauges().unanswered, MAX_ASKED_PER_PEER);
    assert!(!tracker.owes(HEADER, &id(0), &peer(1)), "the oldest goes");
    tracker.cancel_peer(&peer(1), now);
    assert_eq!(tracker.gauges().unanswered, 0);
}

// ----- how much is asked of a peer -----

#[test]
fn the_window_follows_how_fast_a_peer_answers() {
    let mut tracker = DeliveryTracker::new();
    let mut now = Instant::now();
    let (fast, slow) = (peer(1), peer(2));
    let mut next = 0;
    for _ in 0..10 {
        for (p, delay) in [(fast, 100), (slow, 2_500)] {
            let room = tracker.section_room(&p, TX);
            let sent = tracker.request(p, TX, &ids(next..next + room), now);
            assert_eq!(sent.len(), room);
            for n in next..next + room {
                deliver(&mut tracker, p, n, now + Duration::from_millis(delay));
            }
            next += room;
        }
        now += secs(3);
    }
    assert_eq!(tracker.section_room(&fast, TX), MAX_WINDOW);
    assert_eq!(tracker.section_room(&slow, TX), MIN_WINDOW);
    assert_eq!(tracker.section_room(&peer(3), TX), START_WINDOW);
}

#[test]
fn sections_on_their_way_take_up_the_window_until_they_come() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &ids(0..START_WINDOW), now);
    assert_eq!(tracker.section_room(&peer(1), TX), 0);
    assert_eq!(tracker.section_room(&peer(1), EXT), START_WINDOW);
    // Other peers deliver them first, but this one is still sending.
    for n in 0..START_WINDOW {
        tracker.reassign(TX, &id(n), peer(2), now);
        deliver(&mut tracker, peer(2), n, now);
    }
    assert_eq!(tracker.section_room(&peer(1), TX), 0);
    assert!(tracker.request(peer(1), TX, &[id(99)], now).is_empty());
    tracker.note_answer(TX, &id(0), &peer(1), now);
    assert!(tracker.section_room(&peer(1), TX) > 0);
}

#[test]
fn large_sections_are_asked_for_a_few_at_a_time() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    let size = 2_000_000;
    tracker.note_section_size(TX, size);
    let room = tracker.section_room(&peer(1), TX);
    assert_eq!(room, MAX_BYTES_ASKED / size);
    assert_eq!(tracker.per_request(TX), 1);
    assert_eq!(tracker.section_room(&peer(1), EXT), START_WINDOW);
    // The largest section there can be still fits an idle peer.
    tracker.note_section_size(TX, 2 * MAX_BYTES_ASKED);
    assert_eq!(tracker.section_room(&peer(1), TX), 1);
    assert_eq!(tracker.request(peer(1), TX, &ids(0..5), now).len(), 1);
    assert_eq!(tracker.section_room(&peer(1), TX), 0);
    // Small ones again: the expected size comes down with them.
    for _ in 0..400 {
        tracker.note_section_size(TX, 1_000);
    }
    assert_eq!(tracker.section_room(&peer(2), TX), START_WINDOW);
}

// ----- when a section is late -----

#[test]
fn quiet_timeouts_count_windows_and_forget_old_misses() {
    let mut tracker = DeliveryTracker::new();
    let p = peer(1);
    let now = Instant::now();
    tracker.request(p, TX, &ids(0..8), now);
    for ms in 0..8 {
        let at = now + Duration::from_millis(ms);
        tracker.note_section_timeout(&p, at, at);
        assert!(!tracker.sections_paused(&p, at));
    }
    let later = now + DELIVERY_TIMEOUT * 5;
    tracker.note_section_timeout(&p, later, later);
    assert!(!tracker.sections_paused(&p, later));
    let second = later + DELIVERY_TIMEOUT;
    tracker.note_section_timeout(&p, second, second);
    assert!(tracker.sections_paused(&p, second));
    tracker.note_progress(&p, second);
    assert!(!tracker.sections_paused(&p, second));
    // A section released while a message was arriving did not count.
    tracker.note_section_timeout(&p, second, second);
    let quiet = second + DELIVERY_TIMEOUT + secs(1);
    tracker.note_section_timeout(&p, quiet, quiet);
    assert!(!tracker.sections_paused(&p, quiet));
}

#[test]
fn catching_up_on_queued_messages_does_not_end_an_active_pause() {
    let mut tracker = DeliveryTracker::new();
    let p = peer(1);
    let start = Instant::now();
    tracker.request(p, TX, &ids(0..8), start);
    let first = start + secs(4);
    let second = first + secs(4);
    let detected = second + DELIVERY_TIMEOUT * 4;
    tracker.note_section_timeout(&p, first, first);
    tracker.note_section_timeout(&p, second, detected);
    assert!(tracker.sections_paused(&p, detected));

    // The next miss starts a new history at the read cutoff. Only one
    // second has elapsed on the scheduler since it paused this peer.
    let caught_up = detected + secs(1);
    tracker.note_section_timeout(&p, caught_up, caught_up);
    assert!(tracker.sections_paused(&p, caught_up));
    assert!(!tracker.sections_paused(&p, detected + DELIVERY_TIMEOUT));
}

#[test]
fn a_section_is_not_late_while_its_peer_sends_others() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &ids(0..8), now);
    for n in 0..7 {
        let at = now + secs(2 * (n as u64 + 1));
        deliver(&mut tracker, peer(1), n, at);
        assert!(tracker.check_timeouts(at + secs(1)).retryable.is_empty());
    }
    let waiting = tracker.waiting(TX, &id(7), now + secs(15)).unwrap();
    assert_eq!((waiting.quiet, waiting.total), (secs(1), secs(15)));
    // Part of a message counts as well.
    tracker.note_progress(&peer(1), now + secs(17));
    assert!(tracker.check_timeouts(now + secs(19)).retryable.is_empty());
    let result = tracker.check_timeouts(now + secs(21));
    assert_eq!(result.retryable, [(peer(1), vec![(TX, id(7))])]);
}

#[test]
fn another_peer_is_asked_in_the_end_though_the_first_is_busy() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &[id(1)], now);
    for n in 1..=30 {
        tracker.note_progress(&peer(1), now + secs(n));
        assert!(tracker.check_timeouts(now + secs(n)).retryable.is_empty());
    }
    tracker.note_progress(&peer(1), now + secs(31));
    let result = tracker.check_timeouts(now + secs(31));
    assert_eq!(result.retryable, [(peer(1), vec![(TX, id(1))])]);
    assert_eq!(
        tracker.request(peer(2), TX, &[id(1)], now + secs(31)),
        [id(1)]
    );
}

#[test]
fn a_peer_is_not_asked_again_for_what_it_is_about_to_send() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &[id(1)], now);
    tracker.note_progress(&peer(1), now + secs(31));
    let late = tracker.check_timeouts(now + secs(31));
    assert_eq!(late.retryable.len(), 1);
    // No other peer has it: this one keeps the request, and nothing is sent.
    assert!(tracker
        .request(peer(1), TX, &[id(1)], now + secs(31))
        .is_empty());
    assert_eq!(tracker.status(TX, &id(1)), ModifierStatus::Requested);
    assert_eq!(tracker.inflight_count(&peer(1)), 1);
    deliver(&mut tracker, peer(1), 1, now + secs(40));
    assert_eq!(tracker.inflight_count(&peer(1)), 0);
    assert!(!tracker.owes(TX, &id(1), &peer(1)));
}

#[test]
fn a_section_left_out_of_an_answer_is_free_at_once() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &ids(0..4), now);
    tracker.request(peer(1), TX, &ids(4..8), now);
    deliver(&mut tracker, peer(1), 0, now);
    // More of the first answer may follow.
    assert!(tracker.check_timeouts(now).retryable.is_empty());
    deliver(&mut tracker, peer(1), 4, now);
    let mut late = tracker.check_timeouts(now).retryable.remove(0).1;
    late.sort();
    assert_eq!(late, [(TX, id(1)), (TX, id(2)), (TX, id(3))]);
    assert_eq!(tracker.request(peer(1), TX, &[id(1)], now), [id(1)]);
}

#[test]
fn sections_reassigned_one_by_one_share_the_message_they_go_out_in() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    for n in 0..2 {
        tracker.request(peer(1), TX, &[id(n)], now);
        tracker.request(peer(1), EXT, &[id(n)], now);
    }
    // In the order of the blocks, but the extensions are sent first.
    for n in 0..2 {
        assert!(tracker.reassign(TX, &id(n), peer(2), now));
        assert!(tracker.reassign(EXT, &id(n), peer(2), now));
    }
    tracker.note_one_message(EXT, &ids(0..2), &peer(2));
    tracker.note_one_message(TX, &ids(0..2), &peer(2));
    for n in 0..2 {
        tracker.note_answer(EXT, &id(n), &peer(2), now);
        tracker.mark_received(EXT, &id(n));
    }
    assert!(tracker.check_timeouts(now).retryable.is_empty());
    // The answer about the transactions has begun: none comes before it.
    deliver(&mut tracker, peer(2), 1, now);
    assert!(tracker.check_timeouts(now).retryable.is_empty());
    assert_eq!(tracker.gauges().unanswered, 4 + 1);
}

#[test]
fn a_silent_peer_loses_its_sections_as_before() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &ids(0..2), now);
    assert!(tracker
        .check_timeouts(now + DELIVERY_TIMEOUT)
        .retryable
        .is_empty());
    let after = now + DELIVERY_TIMEOUT + Duration::from_millis(1);
    let result = tracker.check_timeouts(after);
    assert_eq!(result.retryable[0].1.len(), 2);
    assert_eq!(result.penalize.len(), 2);
    assert_eq!(tracker.section_room(&peer(1), TX), START_WINDOW);
}

#[test]
fn time_before_a_request_is_sent_does_not_count() {
    let mut tracker = DeliveryTracker::new();
    let now = Instant::now();
    tracker.request(peer(1), TX, &[id(1)], now);
    tracker.note_sent_at(TX, &[id(1)], &peer(1), now + secs(10));
    assert!(tracker.check_timeouts(now + secs(12)).retryable.is_empty());
    assert_eq!(tracker.check_timeouts(now + secs(14)).retryable.len(), 1);
}
