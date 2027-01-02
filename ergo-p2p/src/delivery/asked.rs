//! What each peer was asked for and has not answered yet, and how much more
//! to ask of it.
//!
//! A request can end here — timed out, passed to another peer, satisfied by
//! one — while its answer is still on the way. That answer was asked for all
//! the same, and until it arrives the peer is busy sending it.
//!
//! Block sections are asked for within a window per peer: a number of blocks,
//! so of sections of each type. A peer answers in the order it was asked, and
//! a section waits behind everything asked before it. The window grows while
//! answers arrive quickly, shrinks when they do not, and never holds more than
//! [`MAX_BYTES_ASKED`] at the size of the sections seen lately. How long this
//! node takes to handle an answer that arrived does not matter: the download
//! window bounds what waits here.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use super::{ModifierKey, DELIVERY_TIMEOUT, MAX_IN_FLIGHT_PER_PEER};
use crate::peer::PeerId;
use crate::types::ModifierTypeId;

/// Blocks a peer is asked for before anything is known about it.
pub(super) const START_WINDOW: usize = 16;
/// Smallest window. Several, so that a peer without the lowest blocks is
/// still asked for others.
pub(super) const MIN_WINDOW: usize = 8;
/// Largest window. At a round trip of 200 ms it allows about 480 blocks per
/// second from one peer.
pub(super) const MAX_WINDOW: usize = 96;
/// Bytes of one section type a peer may be asked for at once. Fits the send
/// queue of every peer, where a message can count for up to twice its size.
pub(super) const MAX_BYTES_ASKED: usize = 7 * 1024 * 1024;
/// Bytes one request message should bring. A peer can answer with one message
/// and leave out what goes beyond 8 MB.
const BYTES_PER_REQUEST: usize = MAX_BYTES_ASKED / 2;

/// An answer this fast lets the window grow by one block.
const FAST_ANSWER: Duration = Duration::from_secs(1);
/// An answer this slow halves the window, at most once in this time.
const SLOW_ANSWER: Duration = Duration::from_secs(2);

/// How long an answer is still expected.
pub(super) const ANSWER_TTL: Duration = Duration::from_secs(300);
/// Most unanswered requests remembered for one peer; past it the oldest is
/// dropped. Ten full request windows, as for late answers.
pub(super) const MAX_ASKED_PER_PEER: usize = 10 * MAX_IN_FLIGHT_PER_PEER;
/// Most unanswered requests remembered in total. Past it the peer with the
/// most loses its oldest ones.
pub(super) const MAX_ASKED_TOTAL: usize = 8 * MAX_ASKED_PER_PEER;

/// Index of a block section type in the per-type counts.
fn section_index(type_id: u8) -> Option<usize> {
    match ModifierTypeId::from_byte(type_id)? {
        ModifierTypeId::BlockTransactions => Some(0),
        ModifierTypeId::ADProofs => Some(1),
        ModifierTypeId::Extension => Some(2),
        _ => None,
    }
}

/// Whether the window follows this type and [`MAX_BYTES_ASKED`] applies to
/// it. An extension is limited to 32 KiB.
fn is_large(type_id: u8) -> bool {
    matches!(section_index(type_id), Some(0 | 1))
}

struct Open {
    /// Numbers of the requests that named this modifier, oldest first.
    requests: Vec<u64>,
    asked_at: Instant,
    /// The peer let the time for it pass. An answer still counts as asked
    /// for, but nothing waits for it.
    given_up: bool,
}

struct PeerAsked {
    open: HashMap<ModifierKey, Open>,
    /// Every open request by number, oldest first.
    by_request: BTreeSet<(u64, ModifierKey)>,
    /// Sections still waited for, by [`section_index`].
    waiting: [usize; 3],
    window: usize,
    last_shrunk: Option<Instant>,
    /// When section data last arrived from the peer.
    progress: Option<Instant>,
    /// Message read cutoff of the last quiet timeout.
    last_quiet_cutoff: Option<Instant>,
    /// When the scheduler detected a repeated miss and paused refills.
    paused_at: Option<Instant>,
    /// Number of the newest section request it has answered.
    answered: u64,
}

impl Default for PeerAsked {
    fn default() -> Self {
        Self {
            open: HashMap::new(),
            by_request: BTreeSet::new(),
            waiting: [0; 3],
            window: START_WINDOW,
            last_shrunk: None,
            progress: None,
            last_quiet_cutoff: None,
            paused_at: None,
            answered: 0,
        }
    }
}

impl PeerAsked {
    fn made_progress(&mut self, now: Instant) {
        self.progress = Some(now);
        self.last_quiet_cutoff = None;
        self.paused_at = None;
    }

    fn stop_waiting(&mut self, key: &ModifierKey) {
        if let Some(open) = self.open.get_mut(key).filter(|open| !open.given_up) {
            open.given_up = true;
            if let Some(i) = section_index(key.0) {
                self.waiting[i] = self.waiting[i].saturating_sub(1);
            }
        }
    }

    /// Drop the oldest request; returns whether there was one.
    fn drop_oldest(&mut self) -> bool {
        let Some((number, key)) = self.by_request.pop_first() else {
            return false;
        };
        let mut gone = false;
        if let Some(open) = self.open.get_mut(&key) {
            open.requests.retain(|n| *n != number);
            gone = open.requests.is_empty();
        }
        if gone {
            self.stop_waiting(&key);
            self.open.remove(&key);
        }
        true
    }

    fn shrink(&mut self, now: Instant) {
        if self
            .last_shrunk
            .is_none_or(|at| now.saturating_duration_since(at) >= SLOW_ANSWER)
        {
            self.window = (self.window / 2).max(MIN_WINDOW);
            self.last_shrunk = Some(now);
        }
    }
}

#[derive(Default)]
pub(super) struct Asked {
    peers: HashMap<PeerId, PeerAsked>,
    /// Requests remembered over all peers.
    total: usize,
    next_request: u64,
    /// Size to expect of a large section: the largest seen lately.
    section_bytes: usize,
}

impl Asked {
    /// One request message naming `keys` goes to `peer`.
    pub(super) fn sent(&mut self, peer: PeerId, keys: &[ModifierKey], now: Instant) {
        self.next_request += 1;
        let number = self.next_request;
        for key in keys {
            let asked = self.peers.entry(peer).or_default();
            let open = asked.open.entry(*key).or_insert_with(|| Open {
                requests: Vec::with_capacity(1),
                asked_at: now,
                given_up: true,
            });
            open.asked_at = now;
            open.requests.push(number);
            if std::mem::replace(&mut open.given_up, false) {
                if let Some(i) = section_index(key.0) {
                    asked.waiting[i] += 1;
                }
            }
            asked.by_request.insert((number, *key));
            self.total += 1;
            if asked.by_request.len() > MAX_ASKED_PER_PEER {
                self.total -= usize::from(asked.drop_oldest());
            }
            if self.total > MAX_ASKED_TOTAL {
                self.trim_largest();
            }
        }
    }

    /// The newest requests for `keys` go to `peer` in one message, sent after
    /// all others so far.
    pub(super) fn sent_together(&mut self, peer: &PeerId, keys: &[ModifierKey]) {
        self.next_request += 1;
        let number = self.next_request;
        let Some(asked) = self.peers.get_mut(peer) else {
            return;
        };
        for key in keys {
            if let Some(newest) = asked
                .open
                .get_mut(key)
                .and_then(|open| open.requests.last_mut())
            {
                asked.by_request.remove(&(*newest, *key));
                *newest = number;
                asked.by_request.insert((number, *key));
            }
        }
    }

    /// The request for `key` left for `peer` at `now`.
    pub(super) fn sent_at(&mut self, peer: &PeerId, key: &ModifierKey, now: Instant) {
        if let Some(open) = self
            .peers
            .get_mut(peer)
            .and_then(|asked| asked.open.get_mut(key))
        {
            open.asked_at = open.asked_at.max(now);
        }
    }

    /// `peer` sent something for `key`, whatever it was, that arrived at
    /// `arrived`. Returns whether it was asked to.
    ///
    /// Requests are answered in order, so sections it was asked for in
    /// earlier requests will not come any more: it does not have them, or
    /// they did not fit its answer.
    pub(super) fn answered(
        &mut self,
        peer: &PeerId,
        key: &ModifierKey,
        arrived: Instant,
        now: Instant,
    ) -> bool {
        let Some(asked) = self.peers.get_mut(peer) else {
            return false;
        };
        let Some(open) = asked.open.get_mut(key) else {
            return false;
        };
        let number = open.requests.remove(0);
        asked.by_request.remove(&(number, *key));
        self.total = self.total.saturating_sub(1);
        let (asked_at, last) = (open.asked_at, open.requests.is_empty());
        if last {
            asked.stop_waiting(key);
            asked.open.remove(key);
        }
        if section_index(key.0).is_none() {
            return true;
        }
        asked.made_progress(now);
        if is_large(key.0) {
            let waited = arrived.saturating_duration_since(asked_at);
            if waited <= FAST_ANSWER {
                asked.window = (asked.window + 1).min(MAX_WINDOW);
            } else if waited >= SLOW_ANSWER {
                asked.shrink(now);
            }
        }
        if number > asked.answered {
            let skipped: Vec<ModifierKey> = asked
                .by_request
                .range((asked.answered, (0, [0; 32]))..(number, (0, [0; 32])))
                .map(|(_, key)| *key)
                .filter(|key| section_index(key.0).is_some())
                .collect();
            for key in skipped {
                asked.stop_waiting(&key);
            }
            asked.answered = number;
        }
        true
    }

    /// Whether an answer for `key` is still expected from `peer`.
    pub(super) fn owes(&self, peer: &PeerId, key: &ModifierKey) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|asked| asked.open.contains_key(key))
    }

    /// Identity of the newest unsatisfied wire request to this sender,
    /// independent of which peer currently owns the delivery timer.
    pub(super) fn latest_request(&self, peer: &PeerId, key: &ModifierKey) -> Option<u64> {
        self.peers
            .get(peer)?
            .open
            .get(key)?
            .requests
            .last()
            .copied()
    }

    /// Whether `peer` was asked for `key` and its answer is still waited for.
    pub(super) fn waits_for(&self, peer: &PeerId, key: &ModifierKey) -> bool {
        self.peers
            .get(peer)
            .and_then(|asked| asked.open.get(key))
            .is_some_and(|open| !open.given_up)
    }

    /// Stop waiting for `peer` to answer for `key`.
    pub(super) fn give_up(&mut self, peer: &PeerId, key: &ModifierKey) {
        if let Some(asked) = self.peers.get_mut(peer) {
            asked.stop_waiting(key);
        }
    }

    /// Close just the latest assignment without crediting progress, growing
    /// the window or inferring that earlier requests were skipped.
    pub(super) fn declined(&mut self, peer: &PeerId, key: &ModifierKey) {
        let Some(asked) = self.peers.get_mut(peer) else {
            return;
        };
        asked.stop_waiting(key);
        if let Some(open) = asked.open.get_mut(key) {
            if let Some(number) = open.requests.pop() {
                asked.by_request.remove(&(number, *key));
                self.total = self.total.saturating_sub(1);
            }
            if open.requests.is_empty() {
                asked.open.remove(key);
            }
        }
    }

    /// Socket bytes can belong to any message. Count them as progress only
    /// during an active section wait. A late answer still counts in `answered`.
    pub(super) fn note_progress(&mut self, peer: &PeerId, now: Instant) {
        if let Some(asked) = self.peers.get_mut(peer) {
            if asked.waiting != [0; 3] {
                asked.made_progress(now);
            }
        }
    }

    /// When section data last arrived from `peer`.
    pub(super) fn progress(&self, peer: &PeerId) -> Option<Instant> {
        self.peers.get(peer)?.progress
    }

    pub(super) fn note_section_timeout(&mut self, peer: &PeerId, cutoff: Instant, now: Instant) {
        let Some(asked) = self.peers.get_mut(peer) else {
            return;
        };
        // A skipped id or the total wait limit can expire while its peer
        // is still sending other sections or part of a large message.
        if asked
            .progress
            .is_some_and(|at| cutoff.saturating_duration_since(at) <= DELIVERY_TIMEOUT)
        {
            return;
        }
        // A batch can time out across adjacent ticks. Count at most one
        // miss per delivery interval, measured at the message read cutoff.
        let age = asked
            .last_quiet_cutoff
            .map(|last| cutoff.saturating_duration_since(last));
        if age.is_some_and(|age| age < DELIVERY_TIMEOUT) {
            return;
        }
        asked.last_quiet_cutoff = Some(cutoff);
        // Allow time for the previous pause, another request and tick
        // jitter. If the cutoff jumps forward as the queue drains, an
        // isolated miss leaves any current scheduling pause alone.
        if age.is_some_and(|age| age <= DELIVERY_TIMEOUT * 4) {
            asked.paused_at = Some(now);
        }
    }

    pub(super) fn sections_paused(&self, peer: &PeerId, now: Instant) -> bool {
        self.peers
            .get(peer)
            .and_then(|asked| asked.paused_at)
            .is_some_and(|start| now.saturating_duration_since(start) < DELIVERY_TIMEOUT)
    }

    /// Sections of `type_id` that `peer` may still be asked for. A peer that
    /// is not busy with any can always be asked for one, whatever its size.
    pub(super) fn section_room(&self, peer: &PeerId, type_id: u8) -> usize {
        let Some(i) = section_index(type_id) else {
            return 0;
        };
        let (window, waiting) = self
            .peers
            .get(peer)
            .map_or((START_WINDOW, 0), |asked| (asked.window, asked.waiting[i]));
        let most = if is_large(type_id) && self.section_bytes > 0 {
            window.min((MAX_BYTES_ASKED / self.section_bytes).max(1))
        } else {
            window
        };
        most.saturating_sub(waiting)
    }

    /// Whether less than half of what `peer` may be asked for is on its way.
    pub(super) fn is_half_idle(&self, peer: &PeerId) -> bool {
        let tx = ModifierTypeId::BlockTransactions.as_byte();
        let waiting = self.peers.get(peer).map_or(0, |asked| asked.waiting[0]);
        self.section_room(peer, tx) > waiting
    }

    /// Most sections of `type_id` to name in one request message.
    pub(super) fn per_request(&self, type_id: u8) -> usize {
        if !is_large(type_id) || self.section_bytes == 0 {
            return MAX_WINDOW;
        }
        (BYTES_PER_REQUEST / self.section_bytes).clamp(1, MAX_WINDOW)
    }

    /// Learn the size of a section that arrived. The expected size follows a
    /// larger one at once and a smaller one slowly.
    pub(super) fn note_size(&mut self, type_id: u8, bytes: usize) {
        if is_large(type_id) {
            self.section_bytes = bytes.max(self.section_bytes - self.section_bytes / 32);
        }
    }

    pub(super) fn forget_peer(&mut self, peer: &PeerId) {
        if let Some(asked) = self.peers.remove(peer) {
            self.total = self.total.saturating_sub(asked.by_request.len());
        }
    }

    /// Drop requests no answer is expected for any more, and what is known of
    /// peers that have sent no section for as long.
    pub(super) fn sweep(&mut self, now: Instant) {
        for asked in self.peers.values_mut() {
            while let Some((_, key)) = asked.by_request.first() {
                let old = asked
                    .open
                    .get(key)
                    .is_none_or(|open| now.saturating_duration_since(open.asked_at) >= ANSWER_TTL);
                if !old {
                    break;
                }
                self.total -= usize::from(asked.drop_oldest());
            }
        }
        let recent = |at: Instant| now.saturating_duration_since(at) < ANSWER_TTL;
        self.peers
            .retain(|_, asked| !asked.open.is_empty() || asked.progress.is_some_and(recent));
    }

    fn trim_largest(&mut self) {
        if let Some(asked) = self
            .peers
            .values_mut()
            .max_by_key(|asked| asked.by_request.len())
        {
            for _ in 0..(asked.by_request.len() / 8).max(1) {
                self.total -= usize::from(asked.drop_oldest());
            }
        }
    }

    /// Number of unanswered requests remembered.
    pub(super) fn total(&self) -> usize {
        self.total
    }
}
