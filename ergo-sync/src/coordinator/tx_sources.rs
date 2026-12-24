//! Where else a transaction can be fetched from.
//!
//! One peer at a time owns the request for a transaction id. This module
//! remembers a few other peers that announced the id meanwhile, so that a
//! timeout, a disconnect or a copy that fails admission moves the request on
//! instead of ending it. A transaction id does not cover the input proofs, so
//! two peers can hold different bytes for one id.
//!
//! Every request uses up one announcement, so a transaction nobody can supply
//! is asked for at most once per announcement.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;
use ergo_p2p::peer::PeerId;

type TxId = [u8; 32];

/// Other announcers remembered for one transaction.
pub(super) const MAX_OTHER_ANNOUNCERS: usize = 8;

/// Transactions one peer can be waiting to supply.
const MAX_WAITING_PER_PEER: usize = MAX_IN_FLIGHT_PER_PEER;

/// How long a transaction that no copy could satisfy (an input not in place, a
/// full pool) is left alone before an announcement fetches it again.
pub(super) const TX_HOLD_OFF: Duration = Duration::from_secs(60);

/// Most transactions held off at once; the oldest makes room.
const MAX_HELD_OFF: usize = 10_000;

/// Most failed copies remembered per full-block tip. Further failures on that
/// tip are validated without this shortcut.
const MAX_FAILED_COPIES: usize = 4_096;

/// What admission of a delivered transaction means for fetching its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxDelivery {
    /// Pooled, or refused for a reason every copy of the id shares.
    Settled,
    /// Not taken from this peer, for a reason the id does not cover; another
    /// announcer may do better.
    TryAnotherPeer,
    /// No copy can be taken now, but one may be later.
    HoldOff,
}

/// Whether to ask one announcer for a transaction now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxSource {
    Ask,
    /// Not at the moment, for example while the peer's budget is spent; the
    /// announcer stays remembered.
    Later,
    /// Never: forget that this peer announced it.
    Drop,
}

#[derive(Default)]
pub(super) struct TxSources {
    /// Id in flight (or queued in `refetch`) → other peers that announced it,
    /// in announcement order.
    waiting: HashMap<TxId, Vec<PeerId>>,
    waiting_per_peer: HashMap<PeerId, usize>,
    /// Ids whose request ended without a usable copy.
    refetch: Vec<TxId>,
    /// Ids whose remaining announcers cannot be asked before the next tick.
    deferred: Vec<TxId>,
    held_off: HashMap<TxId, Instant>,
    held_off_order: VecDeque<TxId>,
    /// Hashes of transaction bytes that failed admission on `failed_tip`.
    failed_copies: HashSet<TxId>,
    failed_tip: [u8; 32],
}

impl TxSources {
    /// Remember that `peer` also announced `id`, which another peer owns.
    pub(super) fn add_waiting(&mut self, id: TxId, peer: PeerId) {
        let held = self.waiting_per_peer.entry(peer).or_insert(0);
        let peers = self.waiting.entry(id).or_default();
        if *held < MAX_WAITING_PER_PEER
            && peers.len() < MAX_OTHER_ANNOUNCERS
            && !peers.contains(&peer)
        {
            peers.push(peer);
            *held += 1;
        }
        if peers.is_empty() {
            self.waiting.remove(&id);
        }
        if self.waiting_per_peer.get(&peer) == Some(&0) {
            self.waiting_per_peer.remove(&peer);
        }
    }

    /// Take the announcers waiting for `id`.
    pub(super) fn take_waiting(&mut self, id: &TxId) -> Vec<PeerId> {
        let peers = self.waiting.remove(id).unwrap_or_default();
        for peer in &peers {
            if let Some(held) = self.waiting_per_peer.get_mut(peer) {
                *held -= 1;
                if *held == 0 {
                    self.waiting_per_peer.remove(peer);
                }
            }
        }
        peers
    }

    /// The request for `id` ended without a usable copy: queue it for the next
    /// announcer, if there is one.
    pub(super) fn queue_refetch(&mut self, id: TxId) {
        if self.waiting.contains_key(&id) {
            self.refetch.push(id);
        }
    }

    pub(super) fn take_refetch(&mut self) -> Vec<TxId> {
        std::mem::take(&mut self.refetch)
    }

    /// Every announcer left for `id` has to wait: try again at the next tick.
    pub(super) fn defer_refetch(&mut self, id: TxId) {
        self.deferred.push(id);
    }

    pub(super) fn resume_deferred(&mut self) {
        self.refetch.append(&mut self.deferred);
    }

    pub(super) fn forget_peer(&mut self, peer: &PeerId) {
        if self.waiting_per_peer.remove(peer).is_none() {
            return;
        }
        self.waiting.retain(|_, peers| {
            peers.retain(|p| p != peer);
            !peers.is_empty()
        });
    }

    /// Leave `id` alone for [`TX_HOLD_OFF`]. Does not extend a running one.
    pub(super) fn hold_off(&mut self, id: TxId, now: Instant) {
        self.release_held_off(now);
        if self.held_off.contains_key(&id) {
            return;
        }
        if self.held_off.len() >= MAX_HELD_OFF {
            if let Some(oldest) = self.held_off_order.pop_front() {
                self.held_off.remove(&oldest);
            }
        }
        self.held_off.insert(id, now + TX_HOLD_OFF);
        self.held_off_order.push_back(id);
    }

    pub(super) fn is_held_off(&self, id: &TxId, now: Instant) -> bool {
        self.held_off.get(id).is_some_and(|until| now < *until)
    }

    /// Drop hold-offs that have run out.
    pub(super) fn release_held_off(&mut self, now: Instant) {
        while let Some(id) = self.held_off_order.front() {
            if self.is_held_off(id, now) {
                break;
            }
            self.held_off.remove(id);
            self.held_off_order.pop_front();
        }
    }

    pub(super) fn note_failed_copy(&mut self, bytes_hash: [u8; 32], tip: [u8; 32]) {
        if self.failed_tip != tip {
            self.failed_copies.clear();
            self.failed_tip = tip;
        }
        if self.failed_copies.len() < MAX_FAILED_COPIES {
            self.failed_copies.insert(bytes_hash);
        }
    }

    pub(super) fn is_failed_copy(&self, bytes_hash: &[u8; 32], tip: &[u8; 32]) -> bool {
        self.failed_tip == *tip && self.failed_copies.contains(bytes_hash)
    }

    #[cfg(test)]
    pub(super) fn waiting_for(&self, id: &TxId) -> &[PeerId] {
        self.waiting.get(id).map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    pub(super) fn is_idle(&self) -> bool {
        self.waiting.is_empty()
            && self.waiting_per_peer.is_empty()
            && self.refetch.is_empty()
            && self.deferred.is_empty()
    }
}
