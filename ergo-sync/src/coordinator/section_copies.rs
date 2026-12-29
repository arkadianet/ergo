//! Fetching BlockTransactions sections again: which sources (an IPv4 address or
//! an IPv6 /48 network) were asked and which bytes were seen, in memory only.
//! A round ends after [`MAX_ROUND_COPIES`] sections or [`ROUND_TIMEOUT`]; the
//! next one starts after a pause of [`FIRST_PAUSE`] to [`MAX_PAUSE`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use ergo_p2p::peer::PeerId;

/// Sections that end a round.
pub const MAX_ROUND_COPIES: usize = 3;
/// How long a round waits for a section.
pub const ROUND_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause after the first round. Doubles with every round up to
/// [`MAX_PAUSE`].
pub const FIRST_PAUSE: Duration = Duration::from_secs(60);
/// Longest pause between rounds.
pub const MAX_PAUSE: Duration = Duration::from_secs(16 * 60);

/// Sections tracked at once.
const MAX_TRACKED: usize = 256;
/// Hashes kept per section, oldest dropped first.
const MAX_DIGESTS: usize = 64;
/// Sources kept per section, oldest dropped first.
const MAX_SOURCES: usize = 1024;
/// Stored sections whose supplier is remembered, oldest dropped first.
const MAX_ORIGINS: usize = 8192;

/// Where a copy came from. An IPv6 /48 network counts as one source, as it does
/// for the connection limits.
/// Loopback peers (several nodes on one machine) are told apart by port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Source {
    V4([u8; 4]),
    V6Network([u8; 6]),
    Loopback(SocketAddr),
}

impl Source {
    pub(super) fn of(peer: &PeerId) -> Self {
        match peer.ip().to_canonical() {
            ip if ip.is_loopback() => Self::Loopback(*peer),
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => {
                let [a, b, c, d, e, f, ..] = ip.octets();
                Self::V6Network([a, b, c, d, e, f])
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Origin {
    Peer(Source),
    /// Built by this node.
    Local,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    Asking { since: Instant },
    Paused { until: Instant },
}

#[derive(Debug)]
struct FailedCopies {
    header_id: [u8; 32],
    height: u32,
    phase: Phase,
    /// Sections seen in the current round.
    round_copies: usize,
    rounds: u32,
    /// The last round ended without a section.
    unanswered: bool,
    sources: VecDeque<Source>,
    digests: VecDeque<[u8; 32]>,
    /// The executor put a session mark on the block for this record.
    marked: bool,
}

/// What a round is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyTarget {
    pub section_id: [u8; 32],
    pub header_id: [u8; 32],
    pub height: u32,
    /// The block carries a session mark set for this record.
    pub marked: bool,
}

/// What follows from [`SectionCopies::record_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    /// Ask another source.
    AskAnother { copies: usize },
    /// The round is over.
    RoundOver,
}

/// See the [module documentation](self).
#[derive(Debug, Default)]
pub struct SectionCopies {
    origins: HashMap<[u8; 32], Origin>,
    origin_order: VecDeque<[u8; 32]>,
    failed: HashMap<[u8; 32], FailedCopies>,
    /// Connected peers this node dialed.
    dialed: HashSet<PeerId>,
}

impl SectionCopies {
    /// Replace the set of connected peers this node dialed.
    pub fn set_dialed(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        self.dialed.clear();
        self.dialed.extend(peers);
    }

    /// Whether this node dialed `peer`.
    pub(super) fn is_dialed(&self, peer: &PeerId) -> bool {
        self.dialed.contains(peer)
    }

    /// Remember which peer supplied the section now being stored.
    pub(super) fn note_peer_copy(&mut self, section_id: [u8; 32], peer: &PeerId) {
        self.note_origin(section_id, Origin::Peer(Source::of(peer)));
    }

    /// The stored section was built by this node.
    pub fn note_local_copy(&mut self, section_id: [u8; 32]) {
        self.note_origin(section_id, Origin::Local);
    }

    fn note_origin(&mut self, section_id: [u8; 32], origin: Origin) {
        if self.origins.insert(section_id, origin).is_none() {
            self.origin_order.push_back(section_id);
            if self.origin_order.len() > MAX_ORIGINS {
                if let Some(oldest) = self.origin_order.pop_front() {
                    self.origins.remove(&oldest);
                }
            }
        }
    }

    /// Whether the stored section was built by this node.
    pub fn is_local_copy(&self, section_id: &[u8; 32]) -> bool {
        matches!(self.origins.get(section_id), Some(Origin::Local))
    }

    /// Whether no section is on record.
    pub fn is_empty(&self) -> bool {
        self.failed.is_empty()
    }

    /// Whether this section is on record.
    pub fn is_tracked(&self, section_id: &[u8; 32]) -> bool {
        self.failed.contains_key(section_id)
    }

    /// Whether these bytes were already checked for this section.
    pub fn failed_before(&self, section_id: &[u8; 32], digest: &[u8; 32]) -> bool {
        self.failed
            .get(section_id)
            .is_some_and(|f| f.digests.contains(digest))
    }

    /// Whether this section may be asked of, or taken from, `peer`.
    pub fn may_supply(&self, section_id: &[u8; 32], peer: &PeerId) -> bool {
        let Some(failed) = self.failed.get(section_id) else {
            return true;
        };
        matches!(failed.phase, Phase::Asking { .. }) && !failed.sources.contains(&Source::of(peer))
    }

    /// Record that the stored section with this hash did not pass.
    pub fn record_failure(
        &mut self,
        section_id: [u8; 32],
        header_id: [u8; 32],
        height: u32,
        digest: [u8; 32],
        now: Instant,
    ) -> CopyOutcome {
        let origin = self.origins.remove(&section_id);
        if origin.is_some() {
            self.origin_order.retain(|id| *id != section_id);
        }
        let failed = self
            .failed
            .entry(section_id)
            .or_insert_with(|| FailedCopies {
                header_id,
                height,
                phase: Phase::Asking { since: now },
                round_copies: 0,
                rounds: 0,
                unanswered: false,
                sources: VecDeque::new(),
                digests: VecDeque::new(),
                marked: false,
            });
        if !failed.digests.contains(&digest) {
            push_bounded(&mut failed.digests, digest, MAX_DIGESTS);
        }
        if let Some(Origin::Peer(source)) = origin {
            if !failed.sources.contains(&source) {
                push_bounded(&mut failed.sources, source, MAX_SOURCES);
            }
        }
        failed.round_copies += 1;
        if failed.round_copies < MAX_ROUND_COPIES {
            return CopyOutcome::AskAnother {
                copies: failed.round_copies,
            };
        }
        failed.pause(now);
        CopyOutcome::RoundOver
    }

    /// Rounds that ran out of time. `is_stored` tells whether the section is
    /// stored and waits to be checked; such a round goes on.
    pub fn take_timed_out(
        &mut self,
        now: Instant,
        mut is_stored: impl FnMut(&[u8; 32]) -> bool,
    ) -> Vec<CopyTarget> {
        let mut over = Vec::new();
        for (section_id, failed) in &mut self.failed {
            let Phase::Asking { since } = failed.phase else {
                continue;
            };
            if now.saturating_duration_since(since) >= ROUND_TIMEOUT && !is_stored(section_id) {
                failed.pause(now);
                over.push(failed.target(*section_id));
            }
        }
        over
    }

    /// Start the next round of every section whose pause is over. The caller
    /// lifts the session mark of the targets that have one.
    pub fn take_resumed(&mut self, now: Instant) -> Vec<CopyTarget> {
        let mut resumed = Vec::new();
        for (section_id, failed) in &mut self.failed {
            if !matches!(failed.phase, Phase::Paused { until } if now >= until) {
                continue;
            }
            resumed.push(failed.target(*section_id));
            failed.phase = Phase::Asking { since: now };
            failed.round_copies = 0;
            failed.marked = false;
            if std::mem::take(&mut failed.unanswered) {
                failed.sources.clear();
            }
        }
        resumed
    }

    /// Note that the block now carries a session mark for this record.
    pub fn set_marked(&mut self, section_id: &[u8; 32]) {
        if let Some(failed) = self.failed.get_mut(section_id) {
            failed.marked = true;
        }
    }

    /// Drop the record of a block that applied or got a verdict of its own.
    pub fn forget_header(&mut self, header_id: &[u8; 32]) {
        self.failed.retain(|_, f| f.header_id != *header_id);
    }

    /// Drop records of blocks below `height`, and the lowest ones while more
    /// than `MAX_TRACKED` are kept. The caller lifts their session marks.
    pub fn take_outdated(&mut self, height: u32) -> Vec<CopyTarget> {
        let mut outdated: Vec<CopyTarget> = self
            .failed
            .iter()
            .filter(|(_, f)| f.height < height)
            .map(|(id, f)| f.target(*id))
            .collect();
        let kept = self.failed.len() - outdated.len();
        if kept > MAX_TRACKED {
            let mut rest: Vec<CopyTarget> = self
                .failed
                .iter()
                .filter(|(_, f)| f.height >= height)
                .map(|(id, f)| f.target(*id))
                .collect();
            rest.sort_by_key(|t| t.height);
            outdated.extend(rest.into_iter().take(kept - MAX_TRACKED));
        }
        for target in &outdated {
            self.failed.remove(&target.section_id);
        }
        outdated
    }
}

impl FailedCopies {
    fn pause(&mut self, now: Instant) {
        let pause = FIRST_PAUSE
            .saturating_mul(1 << self.rounds.min(8))
            .min(MAX_PAUSE);
        self.unanswered = self.round_copies == 0;
        self.rounds = self.rounds.saturating_add(1);
        self.phase = Phase::Paused { until: now + pause };
    }

    fn target(&self, section_id: [u8; 32]) -> CopyTarget {
        CopyTarget {
            section_id,
            header_id: self.header_id,
            height: self.height,
            marked: self.marked,
        }
    }
}

fn push_bounded<T>(queue: &mut VecDeque<T>, value: T, max: usize) {
    if queue.len() == max {
        queue.pop_front();
    }
    queue.push_back(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTION: [u8; 32] = [1; 32];
    const HEADER: [u8; 32] = [2; 32];

    fn peer(host: u8, port: u16) -> PeerId {
        PeerId::from(([10, 0, 0, host], port))
    }

    fn fail(copies: &mut SectionCopies, from: PeerId, digest: u8, now: Instant) -> CopyOutcome {
        copies.note_peer_copy(SECTION, &from);
        copies.record_failure(SECTION, HEADER, 5, [digest; 32], now)
    }

    #[test]
    fn a_source_is_an_address_except_on_loopback() {
        let now = Instant::now();
        let mut copies = SectionCopies::default();
        fail(&mut copies, peer(1, 9030), 1, now);
        assert!(!copies.may_supply(&SECTION, &peer(1, 40_000)));
        let mapped: PeerId = "[::ffff:10.0.0.1]:9030".parse().unwrap();
        assert!(!copies.may_supply(&SECTION, &mapped));
        assert!(copies.may_supply(&SECTION, &peer(2, 9030)));
        assert!(copies.may_supply(&[9; 32], &peer(1, 9030)));

        let v6 = |text: &str| -> PeerId { text.parse().unwrap() };
        fail(&mut copies, v6("[2001:db8:1:2::3]:9030"), 1, now);
        for same_network in ["[2001:db8:1:2::4]:9030", "[2001:db8:1:ffff::1]:1"] {
            assert!(!copies.may_supply(&SECTION, &v6(same_network)));
        }
        assert!(copies.may_supply(&SECTION, &v6("[2001:db8:2:2::3]:9030")));

        let mut copies = SectionCopies::default();
        let local = |port| PeerId::from(([127, 0, 0, 1], port));
        fail(&mut copies, local(1), 1, now);
        assert!(!copies.may_supply(&SECTION, &local(1)));
        assert!(copies.may_supply(&SECTION, &local(2)));
    }

    #[test]
    fn pauses_double_up_to_the_longest() {
        let mut now = Instant::now();
        let mut copies = SectionCopies::default();
        let mut host = 0;
        for expected in [60, 120, 240, 480, 960, 960] {
            for n in 1..=MAX_ROUND_COPIES {
                host += 1;
                let outcome = fail(&mut copies, peer(host, 9030), host, now);
                assert_eq!(outcome == CopyOutcome::RoundOver, n == MAX_ROUND_COPIES);
            }
            assert!(!copies.may_supply(&SECTION, &peer(200, 9030)));
            now += Duration::from_secs(expected - 1);
            assert!(copies.take_resumed(now).is_empty());
            now += Duration::from_secs(1);
            assert_eq!(copies.take_resumed(now).len(), 1);
            assert!(!copies.may_supply(&SECTION, &peer(host, 9030)));
            assert!(copies.may_supply(&SECTION, &peer(200, 9030)));
        }
    }

    #[test]
    fn a_stored_copy_keeps_its_round_open() {
        let now = Instant::now();
        let mut copies = SectionCopies::default();
        fail(&mut copies, peer(1, 9030), 1, now);
        assert!(copies
            .take_timed_out(now + ROUND_TIMEOUT, |_| true)
            .is_empty());
        assert_eq!(
            copies.take_timed_out(now + ROUND_TIMEOUT, |_| false).len(),
            1
        );
    }

    #[test]
    fn the_record_is_bounded() {
        let now = Instant::now();
        let mut copies = SectionCopies::default();
        for n in 0..(MAX_ORIGINS + 10) as u32 {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            copies.note_local_copy(id);
        }
        assert_eq!(copies.origins.len(), MAX_ORIGINS);
        assert_eq!(copies.origin_order.len(), MAX_ORIGINS);
        for n in 0..(MAX_TRACKED + 3) as u32 {
            let mut id = [7; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            copies.record_failure(id, id, 100 + n, [1; 32], now);
        }
        let dropped = copies.take_outdated(101);
        let mut heights: Vec<_> = dropped.iter().map(|t| t.height).collect();
        heights.sort_unstable();
        assert_eq!(heights, [100, 101, 102], "outdated first, then the lowest");
        assert_eq!(copies.failed.len(), MAX_TRACKED);
    }
}
