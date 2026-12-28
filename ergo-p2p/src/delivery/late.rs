//! Late-delivery allowances: which peers may still answer a request that has
//! since timed out, been reassigned, or been hedged to them, and which peers
//! already answered without completing it.
//!
//! Every allowance comes from a request this node sent, but a peer decides how
//! many of its announcements it leaves unanswered, so the record is bounded
//! both per peer and in total.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use super::{ModifierKey, MAX_IN_FLIGHT_PER_PEER};
use crate::peer::PeerId;

/// How long an allowance lives after it was last granted. An answer later than
/// this can no longer be "late" in any useful sense — the section has either
/// left the assembly window or been abandoned — and a stale allowance must not
/// suppress a legitimate future `RejectSpam`.
pub(super) const LATE_ACCEPTABLE_TTL: Duration = Duration::from_secs(60);

/// Most allowances kept for one peer; granting another drops its oldest.
///
/// A dropped allowance turns a late answer into an unsolicited one, so the cap
/// sits above what a slow but honest peer accumulates: ten full request
/// windows. A peer that lets every window time out needs 30 s to fill it, and
/// a hedge peer reaches it only when ten primaries' full windows are hedged to
/// it at once.
pub(super) const MAX_LATE_PER_PEER: usize = 10 * MAX_IN_FLIGHT_PER_PEER;

/// Most allowances kept in total. Past it the peer holding the most loses its
/// oldest ones first, so peers that answer keep theirs.
pub(super) const MAX_LATE_TOTAL: usize = 8 * MAX_LATE_PER_PEER;

/// What a peer we asked may still do for a modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LateState {
    /// Its answer is outstanding and will be accepted.
    Pending,
    /// It answered, and the answer did not complete the request. Another
    /// answer is ignored rather than treated as unsolicited: a peer asked
    /// twice for one id honestly answers twice.
    Answered,
}

struct Grant {
    peer: PeerId,
    key: ModifierKey,
    state: LateState,
    granted_at: Instant,
}

/// Bounded `(modifier, peer)` allowances, oldest first.
#[derive(Default)]
pub(super) struct LateAllowances {
    /// Grant sequence number → allowance. Sequence order is grant order.
    grants: BTreeMap<u64, Grant>,
    by_key: HashMap<ModifierKey, Vec<(PeerId, u64)>>,
    by_peer: HashMap<PeerId, BTreeSet<u64>>,
    next_seq: u64,
}

impl LateAllowances {
    /// Allow `peer` to answer for `key`, restarting the TTL if it already may.
    pub(super) fn grant(&mut self, key: ModifierKey, peer: PeerId, now: Instant) {
        self.record(key, peer, LateState::Pending, now);
    }

    /// Note that `peer` answered for `key` without completing the request.
    pub(super) fn answered(&mut self, key: ModifierKey, peer: PeerId, now: Instant) {
        self.record(key, peer, LateState::Answered, now);
    }

    fn record(&mut self, key: ModifierKey, peer: PeerId, state: LateState, now: Instant) {
        if let Some(seq) = self.seq_of(&key, &peer) {
            self.remove(seq);
        }
        if self.by_peer.get(&peer).map_or(0, BTreeSet::len) >= MAX_LATE_PER_PEER {
            self.drop_oldest_of(&peer, 1);
        }
        if self.grants.len() >= MAX_LATE_TOTAL {
            self.trim_largest_holder();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.grants.insert(
            seq,
            Grant {
                peer,
                key,
                state,
                granted_at: now,
            },
        );
        self.by_key
            .entry(key)
            .or_insert_with(|| Vec::with_capacity(1))
            .push((peer, seq));
        self.by_peer.entry(peer).or_default().insert(seq);
    }

    pub(super) fn state(&self, key: &ModifierKey, peer: &PeerId) -> Option<LateState> {
        let seq = self.seq_of(key, peer)?;
        self.grants.get(&seq).map(|grant| grant.state)
    }

    /// Peers with an allowance for this modifier.
    pub(super) fn holders(&self, key: &ModifierKey) -> usize {
        self.by_key.get(key).map_or(0, Vec::len)
    }

    /// Drop every peer's allowance for `key`.
    pub(super) fn forget_key(&mut self, key: &ModifierKey) {
        for (_, seq) in self.by_key.get(key).cloned().unwrap_or_default() {
            self.remove(seq);
        }
    }

    /// Drop every allowance `peer` holds.
    pub(super) fn forget_peer(&mut self, peer: &PeerId) {
        self.drop_oldest_of(peer, usize::MAX);
    }

    /// Drop allowances granted [`LATE_ACCEPTABLE_TTL`] ago or earlier.
    pub(super) fn sweep(&mut self, now: Instant) {
        while let Some((&seq, grant)) = self.grants.first_key_value() {
            if now.saturating_duration_since(grant.granted_at) < LATE_ACCEPTABLE_TTL {
                break;
            }
            self.remove(seq);
        }
    }

    /// Number of modifier ids with at least one record.
    pub(super) fn ids(&self) -> usize {
        self.by_key.len()
    }

    #[cfg(test)]
    pub(super) fn total(&self) -> usize {
        self.grants.len()
    }

    #[cfg(test)]
    pub(super) fn held_by(&self, peer: &PeerId) -> usize {
        self.by_peer.get(peer).map_or(0, BTreeSet::len)
    }

    fn seq_of(&self, key: &ModifierKey, peer: &PeerId) -> Option<u64> {
        self.by_key
            .get(key)?
            .iter()
            .find(|(holder, _)| holder == peer)
            .map(|(_, seq)| *seq)
    }

    /// Drop an eighth of the largest holder's allowances, so the scan for that
    /// holder is spread over many grants.
    fn trim_largest_holder(&mut self) {
        let largest = self
            .by_peer
            .iter()
            .max_by_key(|(_, seqs)| seqs.len())
            .map(|(peer, seqs)| (*peer, (seqs.len() / 8).max(1)));
        if let Some((peer, count)) = largest {
            self.drop_oldest_of(&peer, count);
        }
    }

    fn drop_oldest_of(&mut self, peer: &PeerId, count: usize) {
        let seqs: Vec<u64> = self
            .by_peer
            .get(peer)
            .map(|seqs| seqs.iter().take(count).copied().collect())
            .unwrap_or_default();
        for seq in seqs {
            self.remove(seq);
        }
    }

    fn remove(&mut self, seq: u64) {
        let Some(grant) = self.grants.remove(&seq) else {
            return;
        };
        if let Some(holders) = self.by_key.get_mut(&grant.key) {
            holders.retain(|(_, s)| *s != seq);
            if holders.is_empty() {
                self.by_key.remove(&grant.key);
            }
        }
        if let Some(seqs) = self.by_peer.get_mut(&grant.peer) {
            seqs.remove(&seq);
            if seqs.is_empty() {
                self.by_peer.remove(&grant.peer);
            }
        }
    }
}
