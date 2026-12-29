//! Pending headers that are not on the best-header chain.
//!
//! Such a header may belong to a branch this node has to follow later, so the
//! sections of a few of them are fetched as well. They are bounded by height,
//! by the source that announced them, and by the share of the download slots
//! they may use (see `SyncCoordinator::request_side_sections`). The
//! best-header chain is never subject to these bounds.
//!
//! A header announced by a peer this node dialed is not pushed out, and at a
//! full height it takes the place of one that no dialed peer announced.
//!
//! A header that is refused here is not lost. It stays stored, it is taken
//! when another peer announces it, and it is downloaded like any other as
//! soon as the best-header chain runs through it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use ergo_p2p::peer::PeerId;

use super::section_copies::Source;

/// Side headers pending at one height.
pub(super) const MAX_PER_HEIGHT: usize = 16;
/// Side headers one source may have pending at one height.
pub(super) const MAX_PER_SOURCE_AT_HEIGHT: usize = 2;
/// Side headers one source may have pending in total.
pub(super) const MAX_PER_SOURCE: usize = 64;
/// Announcers remembered per side header.
const MAX_ANNOUNCERS: usize = 8;
/// Announced headers remembered per peer, newest kept.
const MAX_ANNOUNCED: usize = 64;
/// Branches chosen for download that are kept at once, newest first.
const MAX_CHOICES: u64 = 4;

/// Sections of side headers in flight to one peer that announced them.
pub(super) const ANNOUNCED_SLOTS: usize = 32;
/// Sections of side headers in flight to a peer that did not announce them.
pub(super) const UNANNOUNCED_SLOTS: usize = 8;

#[derive(Debug)]
struct SideHeader {
    height: u32,
    /// The source whose allowance this header uses.
    owner: Source,
    announcers: Vec<PeerId>,
    /// A peer this node dialed announced it.
    vouched: bool,
}

/// A block of a branch the executor chose.
#[derive(Debug)]
struct Chosen {
    height: u32,
    choice: u64,
}

/// Outcome of [`SideHeaders::admit`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Admission {
    Admitted,
    /// Admitted in place of this header.
    Replaced([u8; 32]),
    Refused,
}

/// See the [module documentation](self).
#[derive(Debug, Default)]
pub(super) struct SideHeaders {
    headers: HashMap<[u8; 32], SideHeader>,
    /// Ids by height, oldest first.
    by_height: BTreeMap<u32, Vec<[u8; 32]>>,
    per_source: HashMap<Source, usize>,
    /// Blocks of a branch the executor chose to download although it is not
    /// the best-header chain. They are requested like that chain's blocks. One
    /// that was a side header stays in `headers` and is one again afterwards.
    chosen: HashMap<[u8; 32], Chosen>,
    /// Branches chosen so far.
    choices: u64,
    /// Connected peers this node dialed.
    dialed: HashSet<PeerId>,
    /// The headers each peer announced last, on the best chain or not.
    announced: HashMap<PeerId, VecDeque<[u8; 32]>>,
}

impl SideHeaders {
    pub(super) fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Whether this header is pending under the side bounds.
    pub(super) fn contains(&self, id: &[u8; 32]) -> bool {
        self.headers.contains_key(id) && !self.chosen.contains_key(id)
    }

    /// Whether another header is pending at this height under the side bounds.
    pub(super) fn any_at(&self, height: u32) -> bool {
        self.by_height.contains_key(&height)
    }

    /// Replace the set of connected peers this node dialed.
    pub(super) fn set_dialed(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        self.dialed.clear();
        self.dialed.extend(peers);
    }

    /// Whether this header was pending without being on the best-header chain,
    /// so a peer that lacks its block did nothing wrong.
    pub(super) fn is_off_chain(&self, id: &[u8; 32]) -> bool {
        self.headers.contains_key(id) || self.chosen.contains_key(id)
    }

    /// Whether `peer` could still get a side header admitted at `height`.
    pub(super) fn has_allowance(&self, height: u32, peer: &PeerId) -> bool {
        let source = Source::of(peer);
        self.per_source.get(&source).copied().unwrap_or(0) < MAX_PER_SOURCE
            && self.count_at(height, &source) < MAX_PER_SOURCE_AT_HEIGHT
    }

    fn count_at(&self, height: u32, source: &Source) -> usize {
        self.by_height.get(&height).map_or(0, |ids| {
            ids.iter()
                .filter(|id| self.headers[*id].owner == *source)
                .count()
        })
    }

    /// Take a header announced by `peer` if the bounds allow it. At a full
    /// height it replaces the newest header of a source that has several
    /// there, or else, if this node dialed `peer`, the newest one that no
    /// dialed peer announced.
    pub(super) fn admit(&mut self, height: u32, id: [u8; 32], peer: PeerId) -> Admission {
        if !self.has_allowance(height, &peer) {
            return Admission::Refused;
        }
        let vouched = self.dialed.contains(&peer);
        let mut replaced = None;
        let ids = self.by_height.get(&height).map_or(&[][..], Vec::as_slice);
        if ids.len() >= MAX_PER_HEIGHT {
            let mut replaceable = ids
                .iter()
                .rev()
                .copied()
                .filter(|id| !self.headers[id].vouched && !self.chosen.contains_key(id));
            let victim = replaceable
                .clone()
                .find(|id| self.count_at(height, &self.headers[id].owner) > 1)
                .or_else(|| replaceable.next().filter(|_| vouched));
            let Some(victim) = victim else {
                return Admission::Refused;
            };
            self.remove(&victim);
            replaced = Some(victim);
        }
        let owner = Source::of(&peer);
        *self.per_source.entry(owner).or_insert(0) += 1;
        self.by_height.entry(height).or_default().push(id);
        self.headers.insert(
            id,
            SideHeader {
                height,
                owner,
                announcers: vec![peer],
                vouched,
            },
        );
        replaced.map_or(Admission::Admitted, Admission::Replaced)
    }

    /// Note that `peer` announced this header or one of its sections too.
    pub(super) fn note_announcer(&mut self, id: &[u8; 32], peer: PeerId) {
        if let Some(header) = self.headers.get_mut(id) {
            header.vouched |= self.dialed.contains(&peer);
            if header.announcers.len() < MAX_ANNOUNCERS && !header.announcers.contains(&peer) {
                header.announcers.push(peer);
            }
        }
    }

    /// Note that `peer` announced these headers. Whoever delivers them, this
    /// peer can supply the blocks too.
    pub(super) fn note_announced(&mut self, peer: PeerId, ids: &[[u8; 32]]) {
        let announced = self.announced.entry(peer).or_default();
        for id in &ids[ids.len().saturating_sub(MAX_ANNOUNCED)..] {
            if !announced.contains(id) {
                if announced.len() == MAX_ANNOUNCED {
                    announced.pop_front();
                }
                announced.push_back(*id);
            }
        }
    }

    /// Whether `peer` announced this header recently.
    pub(super) fn is_announced_by(&self, id: &[u8; 32], peer: &PeerId) -> bool {
        self.announced.get(peer).is_some_and(|ids| ids.contains(id))
    }

    /// Peers that announced this header recently.
    pub(super) fn announced_by(&self, id: &[u8; 32]) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .announced
            .iter()
            .filter(|(_, ids)| ids.contains(id))
            .map(|(peer, _)| *peer)
            .collect();
        peers.sort_unstable();
        peers
    }

    pub(super) fn announcers(&self, id: &[u8; 32]) -> &[PeerId] {
        self.headers.get(id).map_or(&[], |h| &h.announcers)
    }

    /// Start choosing the blocks of another branch. Returns the blocks of the
    /// oldest one that nothing else keeps pending.
    pub(super) fn begin_choice(&mut self) -> HashSet<[u8; 32]> {
        self.choices += 1;
        let oldest = self.choices.saturating_sub(MAX_CHOICES);
        let expired: Vec<_> = self
            .chosen
            .iter()
            .filter(|(_, chosen)| chosen.choice <= oldest)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            self.chosen.remove(id);
        }
        expired
            .into_iter()
            .filter(|id| !self.headers.contains_key(id))
            .collect()
    }

    /// Mark a block of the branch the executor chose.
    pub(super) fn choose(&mut self, height: u32, id: [u8; 32]) {
        let choice = self.choices;
        self.chosen.insert(id, Chosen { height, choice });
    }

    /// Stop bounding this header: it is no longer pending, or it is on the
    /// best-header chain now.
    pub(super) fn remove(&mut self, id: &[u8; 32]) {
        self.chosen.remove(id);
        let Some(header) = self.headers.remove(id) else {
            return;
        };
        if let Some(ids) = self.by_height.get_mut(&header.height) {
            ids.retain(|other| other != id);
            if ids.is_empty() {
                self.by_height.remove(&header.height);
            }
        }
        if let Some(count) = self.per_source.get_mut(&header.owner) {
            *count -= 1;
            if *count == 0 {
                self.per_source.remove(&header.owner);
            }
        }
    }

    pub(super) fn forget_peer(&mut self, peer: &PeerId) {
        self.announced.remove(peer);
        for header in self.headers.values_mut() {
            header.announcers.retain(|p| p != peer);
        }
    }

    /// Heights that have side headers or chosen blocks, lowest first.
    pub(super) fn heights(&self) -> BTreeSet<u32> {
        let chosen = self.chosen.values().map(|chosen| chosen.height);
        self.by_height.keys().copied().chain(chosen).collect()
    }

    /// Side headers, lowest height first.
    pub(super) fn ids(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.by_height
            .values()
            .flatten()
            .copied()
            .filter(|id| self.contains(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(host: u8) -> PeerId {
        PeerId::from(([10, 0, 0, host], 9030))
    }

    fn id(n: u32) -> [u8; 32] {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    }

    #[test]
    fn a_source_is_bounded_by_height_and_in_total() {
        let mut side = SideHeaders::default();
        assert_eq!(side.admit(5, id(1), peer(1)), Admission::Admitted);
        assert_eq!(side.admit(5, id(2), peer(1)), Admission::Admitted);
        assert_eq!(side.admit(5, id(3), peer(1)), Admission::Refused);
        let same_address = PeerId::from(([10, 0, 0, 1], 40_000));
        assert_eq!(side.admit(5, id(3), same_address), Admission::Refused);
        assert_eq!(side.admit(5, id(3), peer(2)), Admission::Admitted);
        for n in 0..MAX_PER_SOURCE as u32 {
            side.admit(100 + n, id(100 + n), peer(1));
        }
        assert_eq!(side.per_source[&Source::of(&peer(1))], MAX_PER_SOURCE);
        side.remove(&id(1));
        assert_eq!(side.admit(6, id(4), peer(1)), Admission::Admitted);
    }

    #[test]
    fn announced_headers_are_bounded_per_peer() {
        let mut side = SideHeaders::default();
        side.note_announced(peer(1), &[id(1)]);
        let many: Vec<_> = (0..400).map(id).collect();
        side.note_announced(peer(2), &many);
        side.note_announced(peer(2), &many);
        assert_eq!(side.announced[&peer(2)].len(), MAX_ANNOUNCED);
        assert_eq!(side.announced_by(&id(1)), [peer(1)]);
        side.note_announced(peer(1), &[id(399)]);
        assert_eq!(side.announced_by(&id(399)), [peer(1), peer(2)]);
        side.forget_peer(&peer(1));
        assert!(side.announced_by(&id(1)).is_empty());
    }

    #[test]
    fn a_full_height_still_takes_a_header_from_a_new_source() {
        let mut side = SideHeaders::default();
        for n in 0..MAX_PER_HEIGHT as u32 {
            assert_eq!(side.admit(5, id(n), peer(n as u8 / 2)), Admission::Admitted);
        }
        let newest = id(MAX_PER_HEIGHT as u32 - 1);
        assert_eq!(side.admit(5, id(99), peer(99)), Admission::Replaced(newest));
        assert!(side.contains(&id(99)) && !side.contains(&newest));
        assert_eq!(side.by_height[&5].len(), MAX_PER_HEIGHT);
        // Once every source has one, nobody is pushed out.
        for n in 100..100 + MAX_PER_HEIGHT as u32 {
            side.admit(5, id(n), peer(n as u8));
        }
        assert_eq!(side.admit(5, id(200), peer(200)), Admission::Refused);
    }

    #[test]
    fn a_full_height_still_takes_a_header_from_a_dialed_peer() {
        let mut side = SideHeaders::default();
        side.set_dialed([peer(100), peer(101)]);
        for n in 0..MAX_PER_HEIGHT as u32 {
            assert_eq!(side.admit(5, id(n), peer(n as u8)), Admission::Admitted);
        }
        assert_eq!(side.admit(5, id(50), peer(50)), Admission::Refused);
        let newest = id(MAX_PER_HEIGHT as u32 - 1);
        assert_eq!(
            side.admit(5, id(99), peer(100)),
            Admission::Replaced(newest)
        );
        // Announced by a dialed peer later on: kept as well.
        let next = id(MAX_PER_HEIGHT as u32 - 2);
        side.note_announcer(&next, peer(100));
        assert_eq!(
            side.admit(5, id(98), peer(101)),
            Admission::Replaced(id(MAX_PER_HEIGHT as u32 - 3))
        );
        assert!(side.contains(&next) && side.contains(&id(99)));
    }

    #[test]
    fn only_the_newest_chosen_branches_are_kept() {
        let mut side = SideHeaders::default();
        side.admit(5, id(0), peer(1));
        for n in 0..=MAX_CHOICES as u32 {
            let expired = side.begin_choice();
            assert!(expired.is_empty(), "the first one is a side header again");
            side.choose(5, id(n));
        }
        assert!(side.contains(&id(0)));
        assert_eq!(side.chosen.len(), MAX_CHOICES as usize);
        assert_eq!(side.begin_choice(), HashSet::from([id(1)]));
        assert!(!side.is_off_chain(&id(1)));
    }
}
